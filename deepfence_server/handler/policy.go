package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Policy Management — define and enforce security policies, stored as
// SecurityPolicy nodes in neo4j. Ships with built-in defaults (seeded on first
// load) and supports custom user policies.

var policySeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true,
}

// SecurityPolicy is one governance policy. CheckKind, when set, ties the policy
// to a curated evaluator (see policyChecks) so it can be scored against the live
// graph; an empty CheckKind means the policy is advisory (documented intent only).
type SecurityPolicy struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	CheckKind   string `json:"check_kind"`
	// Custom-rule fields (used when CheckKind is empty) — a safe, whitelisted
	// target/field/operator/value that Kyro9 compiles into a parameterized query.
	RuleTarget string `json:"rule_target"`
	RuleField  string `json:"rule_field"`
	RuleOp     string `json:"rule_op"`
	RuleValue  string `json:"rule_value"`
}

var builtinPolicies = []SecurityPolicy{
	{ID: "pol-no-public-s3", Name: "No public S3 buckets", Description: "Storage buckets must not be publicly readable or writable.", Category: "Data Protection", Severity: "critical", Enabled: true, Builtin: true, CheckKind: "public_storage"},
	{ID: "pol-no-open-ingress", Name: "No 0.0.0.0/0 ingress", Description: "Security groups must not allow ingress from the entire internet.", Category: "Network", Severity: "high", Enabled: true, Builtin: true, CheckKind: "open_ingress"},
	{ID: "pol-mfa-admins", Name: "MFA required for admins", Description: "All admin identities must have MFA enabled.", Category: "Identity", Severity: "high", Enabled: true, Builtin: true, CheckKind: "admin_without_mfa"},
	{ID: "pol-encrypt-at-rest", Name: "Encryption at rest", Description: "Storage and databases must be encrypted at rest.", Category: "Data Protection", Severity: "medium", Enabled: true, Builtin: true, CheckKind: "encryption_at_rest"},
	{ID: "pol-no-hardcoded-secrets", Name: "No hardcoded secrets", Description: "Code and IaC must not contain hardcoded credentials.", Category: "AppSec", Severity: "critical", Enabled: true, Builtin: true, CheckKind: "hardcoded_secrets"},
	{ID: "pol-no-kev-exposed", Name: "No internet-exposed KEV vulns", Description: "Known-exploited CVEs must not exist on internet-facing assets.", Category: "Vulnerability", Severity: "critical", Enabled: true, Builtin: true, CheckKind: "kev_exposed"},
	// The 3 below are powered by security-group-rule / RDS / S3 / KMS fields that the
	// scanner fetched but the ingestion struct silently dropped until this fix — see
	// ingesters.CloudResource. Classic CIS-benchmark controls, now checkable for real.
	{ID: "pol-rds-not-public", Name: "RDS not publicly accessible", Description: "Databases must not be reachable from the public internet.", Category: "Network", Severity: "critical", Enabled: true, Builtin: true, CheckKind: "rds_publicly_accessible"},
	{ID: "pol-s3-versioning", Name: "S3 versioning enabled", Description: "Buckets must have versioning enabled to protect against accidental deletion and ransomware.", Category: "Data Protection", Severity: "medium", Enabled: true, Builtin: true, CheckKind: "s3_versioning_disabled"},
	{ID: "pol-kms-rotation", Name: "KMS key rotation enabled", Description: "Customer-managed KMS keys must have automatic rotation enabled.", Category: "Data Protection", Severity: "medium", Enabled: true, Builtin: true, CheckKind: "kms_rotation_disabled"},
	{ID: "pol-cloudtrail-multiregion", Name: "CloudTrail logging, multi-region", Description: "CloudTrail trails must be actively logging and cover all regions.", Category: "Logging", Severity: "high", Enabled: true, Builtin: true, CheckKind: "cloudtrail_not_multi_region"},
	{ID: "pol-guardduty-enabled", Name: "GuardDuty enabled", Description: "GuardDuty threat detection must be enabled in every account.", Category: "Threat Detection", Severity: "high", Enabled: true, Builtin: true, CheckKind: "guardduty_disabled"},
}

// policyCheck is a curated, server-defined evaluator. We deliberately do NOT let
// users supply raw Cypher (that would be arbitrary DB access) — instead a policy
// references a CheckKind from this whitelist. Scope counts in-scope assets;
// Violation counts failing ones; Sample lists a few offenders. All queries use
// coalesce/IS NOT NULL so a missing property yields zero rows, never an error.
type policyCheck struct {
	Label     string
	Scope     string
	Violation string
	Sample    string
}

var policyChecks = map[string]policyCheck{
	"public_storage": {
		Label:     "Public storage buckets",
		Scope:     `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'bucket' OR toLower(coalesce(r.node_type,'')) CONTAINS 's3' OR toLower(coalesce(r.node_type,'')) CONTAINS 'storage' RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE r.bucket_policy_is_public = true RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE r.bucket_policy_is_public = true RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"public_cloud_assets": {
		Label:     "Publicly exposed cloud resources",
		Scope:     `MATCH (r:CloudResource) RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"open_ingress": {
		Label:     "Security groups open to 0.0.0.0/0",
		Scope:     `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'security_group' AND r.is_ingress_open IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'security_group' AND coalesce(r.is_ingress_open,false) = true RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'security_group' AND coalesce(r.is_ingress_open,false) = true RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"admin_without_mfa": {
		Label:     "Admin identities without MFA",
		Scope:     `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.is_admin,false) = true RETURN count(i) AS c`,
		Violation: `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.is_admin,false) = true AND coalesce(i.mfa_enabled,false) = false RETURN count(i) AS c`,
		Sample:    `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.is_admin,false) = true AND coalesce(i.mfa_enabled,false) = false RETURN coalesce(i.name, i.arn, '') AS name, coalesce(i.identity_type,'') AS type LIMIT 25`,
	},
	"encryption_at_rest": {
		Label:     "Unencrypted storage / databases",
		Scope:     `MATCH (r:CloudResource) WHERE r.is_encrypted IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE r.is_encrypted = false RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE r.is_encrypted = false RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"hardcoded_secrets": {
		Label:     "Exposed secrets",
		Scope:     `MATCH (s:Secret) RETURN count(s) AS c`,
		Violation: `MATCH (s:Secret) RETURN count(s) AS c`,
		Sample:    `MATCH (s:Secret) RETURN coalesce(s.name, s.node_id, '') AS name, coalesce(s.level,'') AS type LIMIT 25`,
	},
	"kev_exposed": {
		Label:     "Known-exploited (KEV) vulnerabilities",
		Scope:     `MATCH (v:Vulnerability) RETURN count(v) AS c`,
		Violation: `MATCH (v:Vulnerability) WHERE coalesce(v.cisa_kev,false) OR coalesce(v.vulncheck_kev,false) RETURN count(v) AS c`,
		Sample:    `MATCH (v:Vulnerability) WHERE coalesce(v.cisa_kev,false) OR coalesce(v.vulncheck_kev,false) RETURN coalesce(v.cve_id,'') AS name, coalesce(v.cve_severity,'') AS type LIMIT 25`,
	},
	"public_ip_exposure": {
		Label:     "Resources with a public IP",
		Scope:     `MATCH (r:CloudResource) RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.public_ip_address,'') <> '' RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.public_ip_address,'') <> '' RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"malware_detected": {
		Label:     "Assets matching a malware IOC",
		Scope:     `MATCH (r:CloudResource) RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.malware_ioc_match,false) = true RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.malware_ioc_match,false) = true RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"wildcard_permissions": {
		Label:     "Identities with wildcard (*) permissions",
		Scope:     `MATCH (i:CloudIAMIdentity) RETURN count(i) AS c`,
		Violation: `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.has_wildcard,false) = true RETURN count(i) AS c`,
		Sample:    `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.has_wildcard,false) = true RETURN coalesce(i.name,i.arn,'') AS name, coalesce(i.identity_type,'') AS type LIMIT 25`,
	},
	"toxic_identity": {
		Label:     "Toxic identities (stacked risk)",
		Scope:     `MATCH (i:CloudIAMIdentity) RETURN count(i) AS c`,
		Violation: `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.toxic,false) = true RETURN count(i) AS c`,
		Sample:    `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.toxic,false) = true RETURN coalesce(i.name,i.arn,'') AS name, coalesce(i.identity_type,'') AS type LIMIT 25`,
	},
	"inline_policies": {
		Label:     "Directly-attached (inline) IAM policies",
		Scope:     `MATCH (i:CloudIAMIdentity) RETURN count(i) AS c`,
		Violation: `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.directly_attached,false) = true RETURN count(i) AS c`,
		Sample:    `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.directly_attached,false) = true RETURN coalesce(i.name,i.arn,'') AS name, coalesce(i.identity_type,'') AS type LIMIT 25`,
	},
	"high_privilege_risk": {
		Label:     "High CIEM-risk identities (score ≥ 70)",
		Scope:     `MATCH (i:CloudIAMIdentity) WHERE i.ciem_risk_score IS NOT NULL RETURN count(i) AS c`,
		Violation: `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.ciem_risk_score,0) >= 70 RETURN count(i) AS c`,
		Sample:    `MATCH (i:CloudIAMIdentity) WHERE coalesce(i.ciem_risk_score,0) >= 70 RETURN coalesce(i.name,i.arn,'') AS name, coalesce(i.identity_type,'') AS type LIMIT 25`,
	},
	"ransomware_vuln": {
		Label:     "Vulnerabilities linked to ransomware",
		Scope:     `MATCH (v:Vulnerability) RETURN count(v) AS c`,
		Violation: `MATCH (v:Vulnerability) WHERE coalesce(v.known_ransomware,false) = true RETURN count(v) AS c`,
		Sample:    `MATCH (v:Vulnerability) WHERE coalesce(v.known_ransomware,false) = true RETURN coalesce(v.cve_id,'') AS name, coalesce(v.cve_severity,'') AS type LIMIT 25`,
	},
	"reachable_vuln": {
		Label:     "Vulnerabilities on internet-reachable assets",
		Scope:     `MATCH (v:Vulnerability) RETURN count(v) AS c`,
		Violation: `MATCH (v:Vulnerability) WHERE coalesce(v.has_live_connection,false) = true RETURN count(v) AS c`,
		Sample:    `MATCH (v:Vulnerability) WHERE coalesce(v.has_live_connection,false) = true RETURN coalesce(v.cve_id,'') AS name, coalesce(v.cve_severity,'') AS type LIMIT 25`,
	},
	"critical_vuln": {
		Label:     "Critical-severity vulnerabilities",
		Scope:     `MATCH (v:Vulnerability) RETURN count(v) AS c`,
		Violation: `MATCH (v:Vulnerability) WHERE toLower(coalesce(v.cve_severity,'')) = 'critical' RETURN count(v) AS c`,
		Sample:    `MATCH (v:Vulnerability) WHERE toLower(coalesce(v.cve_severity,'')) = 'critical' RETURN coalesce(v.cve_id,'') AS name, coalesce(v.cve_severity,'') AS type LIMIT 25`,
	},
	"high_risk_vuln": {
		Label:     "High Kyro9-risk vulnerabilities (score ≥ 80)",
		Scope:     `MATCH (v:Vulnerability) RETURN count(v) AS c`,
		Violation: `MATCH (v:Vulnerability) WHERE coalesce(v.df_risk_score,0) >= 80 RETURN count(v) AS c`,
		Sample:    `MATCH (v:Vulnerability) WHERE coalesce(v.df_risk_score,0) >= 80 RETURN coalesce(v.cve_id,'') AS name, coalesce(v.cve_severity,'') AS type LIMIT 25`,
	},
	"failing_critical_controls": {
		Label:     "Failing critical compliance controls",
		Scope:     `MATCH (c:CloudCompliance) RETURN count(c) AS c`,
		Violation: `MATCH (c:CloudCompliance) WHERE coalesce(c.status,'') = 'alarm' AND toLower(coalesce(c.severity,'')) = 'critical' RETURN count(c) AS c`,
		Sample:    `MATCH (c:CloudCompliance) WHERE coalesce(c.status,'') = 'alarm' AND toLower(coalesce(c.severity,'')) = 'critical' RETURN coalesce(c.title,c.control_id,'') AS name, coalesce(c.service,'') AS type LIMIT 25`,
	},
	// --- newly-possible checks, powered by fields that used to be silently dropped
	// during ingestion (see ingesters.CloudResource) ---
	"rds_publicly_accessible": {
		Label:     "Publicly accessible RDS instances",
		Scope:     `MATCH (r:CloudResource) WHERE r.publicly_accessible IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.publicly_accessible,false) = true RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.publicly_accessible,false) = true RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"rds_unencrypted_storage": {
		Label:     "RDS storage not encrypted",
		Scope:     `MATCH (r:CloudResource) WHERE r.storage_encrypted IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.storage_encrypted,true) = false RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.storage_encrypted,true) = false RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"s3_versioning_disabled": {
		Label:     "S3 buckets without versioning",
		Scope:     `MATCH (r:CloudResource) WHERE r.versioning_enabled IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.versioning_enabled,false) = false RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.versioning_enabled,false) = false RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"kms_rotation_disabled": {
		Label:     "KMS keys without rotation enabled",
		Scope:     `MATCH (r:CloudResource) WHERE r.key_rotation_enabled IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.key_rotation_enabled,false) = false RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.key_rotation_enabled,false) = false RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"cloudtrail_not_multi_region": {
		Label:     "CloudTrail not logging / not multi-region",
		Scope:     `MATCH (r:CloudResource) WHERE r.is_logging IS NOT NULL RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE coalesce(r.is_logging,false) = false OR coalesce(r.is_multi_region_trail,false) = false RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE coalesce(r.is_logging,false) = false OR coalesce(r.is_multi_region_trail,false) = false RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
	"guardduty_disabled": {
		Label:     "GuardDuty detector disabled",
		Scope:     `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'guardduty' RETURN count(r) AS c`,
		Violation: `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'guardduty' AND toLower(coalesce(r.status,'')) <> 'enabled' RETURN count(r) AS c`,
		Sample:    `MATCH (r:CloudResource) WHERE toLower(coalesce(r.node_type,'')) CONTAINS 'guardduty' AND toLower(coalesce(r.status,'')) <> 'enabled' RETURN coalesce(r.node_name,r.resource_id,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 25`,
	},
}

// policyCheckCatalog is the sorted, UI-facing list of available check kinds.
func policyCheckCatalog() []map[string]string {
	kinds := make([]string, 0, len(policyChecks))
	for k := range policyChecks {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	out := make([]map[string]string, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, map[string]string{"kind": k, "label": policyChecks[k].Label})
	}
	return out
}

// ---- Custom-rule builder ----------------------------------------------------
// A custom policy is expressed as target/field/operator/value, all drawn from
// the whitelists below. buildRuleQueries compiles that into a parameterized
// Cypher query (value passed as a bind parameter, field/label from whitelist) so
// users can author their own evaluated policies WITHOUT ever supplying raw Cypher.

type ruleFieldDef struct{ Name, Label, Type string } // Type: bool | string | number

type ruleTargetDef struct {
	Label  string // neo4j node label
	NameEx string // sample "name" expression
	TypeEx string // sample "type" expression
	Fields []ruleFieldDef
}

var ruleTargets = map[string]ruleTargetDef{
	"cloud_resource": {"CloudResource", "coalesce(n.node_name,n.resource_id,n.node_id,'')", "coalesce(n.node_type,'')", []ruleFieldDef{
		{"node_type", "Resource type", "string"},
		{"is_encrypted", "Encrypted at rest", "bool"},
		{"is_ingress_open", "Ingress open to internet", "bool"},
		{"bucket_policy_is_public", "Publicly accessible bucket", "bool"},
		{"public_ip_address", "Public IP address", "string"},
		{"malware_ioc_match", "Malware IOC match", "bool"},
		{"account_id", "Account ID", "string"},
		{"cloud_region", "Region", "string"},
	}},
	"identity": {"CloudIAMIdentity", "coalesce(n.name,n.arn,'')", "coalesce(n.identity_type,'')", []ruleFieldDef{
		{"is_admin", "Is admin", "bool"},
		{"mfa_enabled", "MFA enabled", "bool"},
		{"has_wildcard", "Has wildcard (*) permission", "bool"},
		{"toxic", "Toxic combination", "bool"},
		{"directly_attached", "Inline policy attached", "bool"},
		{"ciem_risk_score", "CIEM risk score", "number"},
		{"identity_type", "Identity type", "string"},
	}},
	"vulnerability": {"Vulnerability", "coalesce(n.cve_id,'')", "coalesce(n.cve_severity,'')", []ruleFieldDef{
		{"cve_severity", "Severity", "string"},
		{"cve_cvss_score", "CVSS score", "number"},
		{"df_risk_score", "Kyro9 risk score", "number"},
		{"epss_score", "EPSS score", "number"},
		{"cisa_kev", "CISA KEV", "bool"},
		{"vulncheck_kev", "VulnCheck KEV", "bool"},
		{"known_ransomware", "Known ransomware", "bool"},
		{"has_live_connection", "Reachable / live", "bool"},
	}},
	"secret": {"Secret", "coalesce(n.name,n.node_id,'')", "coalesce(n.level,'')", []ruleFieldDef{
		{"level", "Severity level", "string"},
		{"name", "Name", "string"},
	}},
	"compliance": {"CloudCompliance", "coalesce(n.title,n.control_id,'')", "coalesce(n.service,'')", []ruleFieldDef{
		{"status", "Status (alarm/ok/info)", "string"},
		{"severity", "Severity", "string"},
		{"service", "Service", "string"},
		{"compliance_check_type", "Framework", "string"},
	}},
}

// ruleOperators: Value = none (no value input) | req (string) | num (number).
var ruleOperators = []struct{ Op, Label, Value string }{
	{"is_true", "is true", "none"},
	{"is_false", "is false", "none"},
	{"eq", "equals", "req"},
	{"neq", "does not equal", "req"},
	{"contains", "contains", "req"},
	{"gt", "greater than", "num"},
	{"gte", "at least", "num"},
	{"lt", "less than", "num"},
	{"lte", "at most", "num"},
	{"exists", "is set", "none"},
	{"not_exists", "is missing", "none"},
}

func ruleOpValid(op string) bool {
	for _, o := range ruleOperators {
		if o.Op == op {
			return true
		}
	}
	return false
}

func ruleFieldType(target, field string) (string, bool) {
	t, ok := ruleTargets[target]
	if !ok {
		return "", false
	}
	for _, f := range t.Fields {
		if f.Name == field {
			return f.Type, true
		}
	}
	return "", false
}

// buildRuleQueries validates a custom rule against the whitelists and returns
// scope/violation/sample Cypher plus bind params. Never interpolates user input
// except the whitelisted field/label; the value is always a bind parameter.
func buildRuleQueries(target, field, op, value string) (scope, viol, sample string, params map[string]interface{}, err error) {
	t, ok := ruleTargets[target]
	if !ok {
		return "", "", "", nil, fmt.Errorf("unknown rule target %q", target)
	}
	ftype, ok := ruleFieldType(target, field)
	if !ok {
		return "", "", "", nil, fmt.Errorf("unknown field %q for %q", field, target)
	}
	if !ruleOpValid(op) {
		return "", "", "", nil, fmt.Errorf("unknown operator %q", op)
	}
	params = map[string]interface{}{}
	prop := "n.`" + field + "`"
	scopeCond := prop + " IS NOT NULL"
	var cond string
	switch op {
	case "is_true":
		cond = "coalesce(" + prop + ",false) = true"
	case "is_false":
		cond = "coalesce(" + prop + ",false) = false"
	case "exists":
		cond, scopeCond = prop+" IS NOT NULL", ""
	case "not_exists":
		cond, scopeCond = prop+" IS NULL", ""
	case "eq", "neq":
		symEq := map[string]string{"eq": "=", "neq": "<>"}[op]
		switch ftype {
		case "bool":
			params["val"] = value == "true"
			cond = "coalesce(" + prop + ",false) " + symEq + " $val"
		case "number":
			f, e := strconv.ParseFloat(value, 64)
			if e != nil {
				return "", "", "", nil, fmt.Errorf("value must be a number")
			}
			params["val"] = f
			cond = prop + " " + symEq + " $val"
		default:
			params["val"] = value
			cond = "toString(coalesce(" + prop + ",'')) " + symEq + " $val"
		}
	case "contains":
		params["val"] = value
		cond = "toLower(toString(coalesce(" + prop + ",''))) CONTAINS toLower($val)"
	case "gt", "gte", "lt", "lte":
		f, e := strconv.ParseFloat(value, 64)
		if e != nil {
			return "", "", "", nil, fmt.Errorf("value must be a number")
		}
		params["val"] = f
		sym := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
		cond = "coalesce(" + prop + ",0) " + sym + " $val"
	}
	label := t.Label
	if scopeCond == "" {
		scope = "MATCH (n:" + label + ") RETURN count(n) AS c"
	} else {
		scope = "MATCH (n:" + label + ") WHERE " + scopeCond + " RETURN count(n) AS c"
	}
	viol = "MATCH (n:" + label + ") WHERE " + cond + " RETURN count(n) AS c"
	sample = "MATCH (n:" + label + ") WHERE " + cond + " RETURN " + t.NameEx + " AS name, " + t.TypeEx + " AS type LIMIT 25"
	return
}

// ruleSchemaCatalog is the UI-facing description of targets, fields and operators
// so the frontend can render the custom-rule builder.
func ruleSchemaCatalog() map[string]interface{} {
	order := []string{"cloud_resource", "identity", "vulnerability", "secret", "compliance"}
	labels := map[string]string{
		"cloud_resource": "Cloud resource", "identity": "Identity (IAM)",
		"vulnerability": "Vulnerability", "secret": "Secret", "compliance": "Compliance control",
	}
	targets := []map[string]interface{}{}
	for _, k := range order {
		fields := []map[string]string{}
		for _, f := range ruleTargets[k].Fields {
			fields = append(fields, map[string]string{"name": f.Name, "label": f.Label, "type": f.Type})
		}
		targets = append(targets, map[string]interface{}{"key": k, "label": labels[k], "fields": fields})
	}
	ops := []map[string]string{}
	for _, o := range ruleOperators {
		ops = append(ops, map[string]string{"op": o.Op, "label": o.Label, "value": o.Value})
	}
	return map[string]interface{}{"targets": targets, "operators": ops}
}

// PolicyUpsertRequest creates or updates a policy.
type PolicyUpsertRequest struct {
	ID          string `json:"id"`
	Name        string `json:"name" validate:"required" required:"true"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	CheckKind   string `json:"check_kind"`
	RuleTarget  string `json:"rule_target"`
	RuleField   string `json:"rule_field"`
	RuleOp      string `json:"rule_op"`
	RuleValue   string `json:"rule_value"`
}

// PolicyDeleteRequest removes a custom policy.
type PolicyDeleteRequest struct {
	ID string `json:"id" validate:"required" required:"true"`
}

// ListPolicies returns all policies, seeding built-ins on first use.
func (h *Handler) ListPolicies(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	// seed built-ins once
	seeds := make([]map[string]interface{}, 0, len(builtinPolicies))
	for _, p := range builtinPolicies {
		seeds = append(seeds, map[string]interface{}{
			"id": p.ID, "name": p.Name, "description": p.Description,
			"category": p.Category, "severity": p.Severity, "check_kind": p.CheckKind,
		})
	}
	// ON CREATE seeds the immutable defaults; the unconditional SET backfills
	// check_kind onto built-ins that were seeded before evaluation existed.
	if _, err := session.Run(ctx, `
		UNWIND $seeds AS s
		MERGE (p:SecurityPolicy{id: s.id})
		ON CREATE SET p.name=s.name, p.description=s.description, p.category=s.category,
		              p.severity=s.severity, p.enabled=true, p.builtin=true, p.created_at=TIMESTAMP()
		SET p.check_kind = s.check_kind`,
		map[string]interface{}{"seeds": seeds}); err != nil {
		log.Warn().Err(err).Msg("seed policies")
	}

	policies := []SecurityPolicy{}
	if res, err := session.Run(ctx, `
		MATCH (p:SecurityPolicy)
		RETURN p.id AS id, coalesce(p.name,'') AS name, coalesce(p.description,'') AS description,
		       coalesce(p.category,'') AS category, coalesce(p.severity,'') AS severity,
		       coalesce(p.enabled,true) AS enabled, coalesce(p.builtin,false) AS builtin,
		       coalesce(p.check_kind,'') AS check_kind,
		       coalesce(p.rule_target,'') AS rule_target, coalesce(p.rule_field,'') AS rule_field,
		       coalesce(p.rule_op,'') AS rule_op, coalesce(p.rule_value,'') AS rule_value
		ORDER BY builtin DESC, name`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				p := SecurityPolicy{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"),
					Description: recStr(rec, "description"), Category: recStr(rec, "category"),
					Severity: recStr(rec, "severity"), CheckKind: recStr(rec, "check_kind"),
					RuleTarget: recStr(rec, "rule_target"), RuleField: recStr(rec, "rule_field"),
					RuleOp: recStr(rec, "rule_op"), RuleValue: recStr(rec, "rule_value"),
				}
				if v, ok := rec.Get("enabled"); ok {
					p.Enabled, _ = v.(bool)
				}
				if v, ok := rec.Get("builtin"); ok {
					p.Builtin, _ = v.(bool)
				}
				policies = append(policies, p)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"policies":    policies,
		"checks":      policyCheckCatalog(),
		"rule_schema": ruleSchemaCatalog(),
	}); err != nil {
		log.Error().Msg(err.Error())
	}
}

// UpsertPolicy creates or updates a policy (custom policies get a generated id).
func (h *Handler) UpsertPolicy(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req PolicyUpsertRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	if req.Severity == "" {
		req.Severity = "medium"
	}
	if !policySeverities[req.Severity] {
		h.respondError(&BadDecoding{fmt.Errorf("invalid severity %q", req.Severity)}, w)
		return
	}
	if req.CheckKind != "" {
		if _, ok := policyChecks[req.CheckKind]; !ok {
			h.respondError(&BadDecoding{fmt.Errorf("unknown check_kind %q", req.CheckKind)}, w)
			return
		}
		// a curated check wins — clear any rule fields to avoid ambiguity
		req.RuleTarget, req.RuleField, req.RuleOp, req.RuleValue = "", "", "", ""
	} else if req.RuleTarget != "" || req.RuleField != "" || req.RuleOp != "" {
		if _, _, _, _, err := buildRuleQueries(req.RuleTarget, req.RuleField, req.RuleOp, req.RuleValue); err != nil {
			h.respondError(&BadDecoding{err}, w)
			return
		}
	}
	id := req.ID
	if id == "" {
		id = "pol-custom-" + slugifyPolicy(req.Name)
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	if _, err := session.Run(ctx, `
		MERGE (p:SecurityPolicy{id: $id})
		ON CREATE SET p.created_at=TIMESTAMP(), p.builtin=false
		SET p.name=$name, p.description=$description, p.category=$category,
		    p.severity=$severity, p.enabled=$enabled, p.check_kind=$check_kind,
		    p.rule_target=$rt, p.rule_field=$rf, p.rule_op=$ro, p.rule_value=$rv, p.updated_at=TIMESTAMP()`,
		map[string]interface{}{
			"id": id, "name": req.Name, "description": req.Description,
			"category": req.Category, "severity": req.Severity, "enabled": req.Enabled,
			"check_kind": req.CheckKind, "rt": req.RuleTarget, "rf": req.RuleField,
			"ro": req.RuleOp, "rv": req.RuleValue,
		}); err != nil {
		log.Error().Msgf("upsert policy: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok", "id": id})
}

// DeletePolicy removes a custom (non-builtin) policy.
func (h *Handler) DeletePolicy(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req PolicyDeleteRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	// only custom policies may be deleted; built-ins can only be disabled.
	if _, err := session.Run(ctx,
		`MATCH (p:SecurityPolicy{id:$id}) WHERE coalesce(p.builtin,false)=false DELETE p`,
		map[string]interface{}{"id": req.ID}); err != nil {
		log.Error().Msgf("delete policy: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// PolicyEvalResult is the outcome of evaluating one policy against the graph.
type PolicyEvalResult struct {
	ID         string              `json:"id"`
	CheckKind  string              `json:"check_kind"`
	Status     string              `json:"status"` // pass | fail | no_data | manual | disabled
	Violations int64               `json:"violations"`
	Scope      int64               `json:"scope"`
	Sample     []map[string]string `json:"sample"`
}

// EvaluatePolicies scores every policy against the live graph. Policies with no
// CheckKind are "manual" (advisory); disabled policies are skipped as "disabled";
// checks with no in-scope assets report "no_data" rather than a misleading pass.
func (h *Handler) EvaluatePolicies(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// load every policy's evaluation inputs
	pols := loadPolicyEvalInputs(ctx, session)

	results := make([]PolicyEvalResult, 0, len(pols))
	summary := map[string]int{"pass": 0, "fail": 0, "no_data": 0, "manual": 0, "disabled": 0}
	for _, p := range pols {
		res := PolicyEvalResult{ID: p.id, CheckKind: p.kind, Sample: []map[string]string{}}
		if !p.enabled {
			res.Status = "disabled"
		} else {
			res.Status, res.Scope, res.Violations, res.Sample = evalPolicyGraph(ctx, session, p.kind, p.rt, p.rf, p.ro, p.rv)
		}
		summary[res.Status]++
		results = append(results, res)
	}

	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"results": results,
		"summary": summary,
	}); err != nil {
		log.Error().Msg(err.Error())
	}
}

// policyEvalInput holds one policy's evaluation config.
type policyEvalInput struct {
	id, kind, rt, rf, ro, rv string
	enabled                  bool
}

// loadPolicyEvalInputs reads id/enabled/check_kind + custom-rule fields for all policies.
func loadPolicyEvalInputs(ctx context.Context, session neo4j.SessionWithContext) []policyEvalInput {
	out := []policyEvalInput{}
	res, err := session.Run(ctx, `
		MATCH (p:SecurityPolicy)
		RETURN p.id AS id, coalesce(p.enabled,true) AS enabled, coalesce(p.check_kind,'') AS check_kind,
		       coalesce(p.rule_target,'') AS rt, coalesce(p.rule_field,'') AS rf,
		       coalesce(p.rule_op,'') AS ro, coalesce(p.rule_value,'') AS rv
		ORDER BY id`, nil)
	if err != nil {
		return out
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		return out
	}
	for _, rec := range recs {
		p := policyEvalInput{
			id: recStr(rec, "id"), kind: recStr(rec, "check_kind"),
			rt: recStr(rec, "rt"), rf: recStr(rec, "rf"),
			ro: recStr(rec, "ro"), rv: recStr(rec, "rv"),
		}
		if v, ok := rec.Get("enabled"); ok {
			p.enabled, _ = v.(bool)
		}
		out = append(out, p)
	}
	return out
}

// evalPolicyGraph evaluates one enabled policy (curated check OR custom rule) and
// returns its status + counts + sample offenders. Shared by the evaluate endpoint
// and the Issues inbox so both see identical results.
func evalPolicyGraph(ctx context.Context, session neo4j.SessionWithContext,
	kind, rt, rf, ro, rv string) (status string, scope, viol int64, sample []map[string]string) {
	sample = []map[string]string{}
	var scopeQ, violQ, sampleQ string
	var params map[string]interface{}
	switch {
	case kind != "":
		chk, ok := policyChecks[kind]
		if !ok {
			return "manual", 0, 0, sample
		}
		scopeQ, violQ, sampleQ = chk.Scope, chk.Violation, chk.Sample
	case rt != "" && rf != "" && ro != "":
		var err error
		scopeQ, violQ, sampleQ, params, err = buildRuleQueries(rt, rf, ro, rv)
		if err != nil {
			return "manual", 0, 0, sample
		}
	default:
		return "manual", 0, 0, sample
	}
	if rec := readSingle2(ctx, session, scopeQ, params); rec != nil {
		scope = ovInt(rec, "c")
	}
	if scope == 0 {
		return "no_data", 0, 0, sample
	}
	if rec := readSingle2(ctx, session, violQ, params); rec != nil {
		viol = ovInt(rec, "c")
	}
	if viol > 0 {
		return "fail", scope, viol, policySample(ctx, session, sampleQ, params)
	}
	return "pass", scope, viol, sample
}

// policySample runs a sample query and returns up to a few offending assets.
func policySample(ctx context.Context, session neo4j.SessionWithContext, q string, params map[string]interface{}) []map[string]string {
	out := []map[string]string{}
	res, err := session.Run(ctx, q, params)
	if err != nil {
		return out
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		return out
	}
	for _, rec := range recs {
		out = append(out, map[string]string{"name": recStr(rec, "name"), "type": recStr(rec, "type")})
	}
	return out
}

// ImportPolicyItem is one policy in an import payload (policy-as-code).
type ImportPolicyItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     *bool  `json:"enabled"`
	CheckKind   string `json:"check_kind"`
	RuleTarget  string `json:"rule_target"`
	RuleField   string `json:"rule_field"`
	RuleOp      string `json:"rule_op"`
	RuleValue   string `json:"rule_value"`
}

// ImportPolicies bulk-creates/updates policies from a JSON document. It accepts
// either a bare array or {"policies":[...]}. Each item is validated the same way
// as a single upsert; invalid items are skipped and reported, valid ones imported.
// Raw Cypher is never accepted — check_kind must reference a known evaluator.
func (h *Handler) ImportPolicies(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxPostRequestSize))
	if err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}

	// accept {"policies":[...]} or a bare [...]
	var items []ImportPolicyItem
	var wrapped struct {
		Policies []ImportPolicyItem `json:"policies"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Policies != nil {
		items = wrapped.Policies
	} else if err := json.Unmarshal(body, &items); err != nil {
		h.respondError(&BadDecoding{fmt.Errorf("expected a JSON array of policies or {\"policies\":[...]}")}, w)
		return
	}
	if len(items) == 0 {
		h.respondError(&BadDecoding{fmt.Errorf("no policies found in payload")}, w)
		return
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	imported := 0
	errs := []string{}
	for idx, it := range items {
		label := it.Name
		if label == "" {
			label = fmt.Sprintf("item %d", idx+1)
		}
		if it.Name == "" {
			errs = append(errs, fmt.Sprintf("%s: missing name", label))
			continue
		}
		sev := it.Severity
		if sev == "" {
			sev = "medium"
		}
		if !policySeverities[sev] {
			errs = append(errs, fmt.Sprintf("%s: invalid severity %q", label, it.Severity))
			continue
		}
		if it.CheckKind != "" {
			if _, ok := policyChecks[it.CheckKind]; !ok {
				errs = append(errs, fmt.Sprintf("%s: unknown check_kind %q", label, it.CheckKind))
				continue
			}
			it.RuleTarget, it.RuleField, it.RuleOp, it.RuleValue = "", "", "", ""
		} else if it.RuleTarget != "" || it.RuleField != "" || it.RuleOp != "" {
			if _, _, _, _, err := buildRuleQueries(it.RuleTarget, it.RuleField, it.RuleOp, it.RuleValue); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", label, err))
				continue
			}
		}
		id := it.ID
		if id == "" {
			id = "pol-custom-" + slugifyPolicy(it.Name)
		}
		enabled := true
		if it.Enabled != nil {
			enabled = *it.Enabled
		}
		// imports never create built-ins
		if _, err := session.Run(ctx, `
			MERGE (p:SecurityPolicy{id: $id})
			ON CREATE SET p.created_at=TIMESTAMP(), p.builtin=false
			SET p.name=$name, p.description=$description, p.category=$category,
			    p.severity=$severity, p.enabled=$enabled, p.check_kind=$check_kind,
			    p.rule_target=$rt, p.rule_field=$rf, p.rule_op=$ro, p.rule_value=$rv, p.updated_at=TIMESTAMP()`,
			map[string]interface{}{
				"id": id, "name": it.Name, "description": it.Description,
				"category": it.Category, "severity": sev, "enabled": enabled,
				"check_kind": it.CheckKind, "rt": it.RuleTarget, "rf": it.RuleField,
				"ro": it.RuleOp, "rv": it.RuleValue,
			}); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		imported++
	}

	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"imported": imported,
		"skipped":  len(items) - imported,
		"errors":   errs,
	}); err != nil {
		log.Error().Msg(err.Error())
	}
}

// slugifyPolicy makes a stable id fragment from a policy name.
func slugifyPolicy(name string) string {
	out := make([]rune, 0, len(name))
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			out = append(out, r)
		case r >= 'A' && r <= 'Z':
			out = append(out, r+32)
		case r == ' ' || r == '-' || r == '_':
			out = append(out, '-')
		}
	}
	if len(out) == 0 {
		return "policy"
	}
	return string(out)
}
