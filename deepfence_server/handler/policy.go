package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"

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
}

var builtinPolicies = []SecurityPolicy{
	{"pol-no-public-s3", "No public S3 buckets", "Storage buckets must not be publicly readable or writable.", "Data Protection", "critical", true, true, "public_storage"},
	{"pol-no-open-ingress", "No 0.0.0.0/0 ingress", "Security groups must not allow ingress from the entire internet.", "Network", "high", true, true, "open_ingress"},
	{"pol-mfa-admins", "MFA required for admins", "All admin identities must have MFA enabled.", "Identity", "high", true, true, "admin_without_mfa"},
	{"pol-encrypt-at-rest", "Encryption at rest", "Storage and databases must be encrypted at rest.", "Data Protection", "medium", true, true, "encryption_at_rest"},
	{"pol-no-hardcoded-secrets", "No hardcoded secrets", "Code and IaC must not contain hardcoded credentials.", "AppSec", "critical", true, true, "hardcoded_secrets"},
	{"pol-no-kev-exposed", "No internet-exposed KEV vulns", "Known-exploited CVEs must not exist on internet-facing assets.", "Vulnerability", "critical", true, true, "kev_exposed"},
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

// PolicyUpsertRequest creates or updates a policy.
type PolicyUpsertRequest struct {
	ID          string `json:"id"`
	Name        string `json:"name" validate:"required" required:"true"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	CheckKind   string `json:"check_kind"`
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
		       coalesce(p.check_kind,'') AS check_kind
		ORDER BY builtin DESC, name`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				p := SecurityPolicy{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"),
					Description: recStr(rec, "description"), Category: recStr(rec, "category"),
					Severity: recStr(rec, "severity"), CheckKind: recStr(rec, "check_kind"),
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
		"policies": policies,
		"checks":   policyCheckCatalog(),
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
		    p.severity=$severity, p.enabled=$enabled, p.check_kind=$check_kind, p.updated_at=TIMESTAMP()`,
		map[string]interface{}{
			"id": id, "name": req.Name, "description": req.Description,
			"category": req.Category, "severity": req.Severity, "enabled": req.Enabled,
			"check_kind": req.CheckKind,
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

	// load id/enabled/check_kind for all policies
	type pol struct {
		id, kind string
		enabled  bool
	}
	pols := []pol{}
	if res, err := session.Run(ctx, `
		MATCH (p:SecurityPolicy)
		RETURN p.id AS id, coalesce(p.enabled,true) AS enabled, coalesce(p.check_kind,'') AS check_kind
		ORDER BY id`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				p := pol{id: recStr(rec, "id"), kind: recStr(rec, "check_kind")}
				if v, ok := rec.Get("enabled"); ok {
					p.enabled, _ = v.(bool)
				}
				pols = append(pols, p)
			}
		}
	}

	results := make([]PolicyEvalResult, 0, len(pols))
	summary := map[string]int{"pass": 0, "fail": 0, "no_data": 0, "manual": 0, "disabled": 0}
	for _, p := range pols {
		res := PolicyEvalResult{ID: p.id, CheckKind: p.kind, Sample: []map[string]string{}}
		switch {
		case !p.enabled:
			res.Status = "disabled"
		case p.kind == "":
			res.Status = "manual"
		default:
			chk, ok := policyChecks[p.kind]
			if !ok {
				res.Status = "manual"
				break
			}
			if rec := readSingle(ctx, session, chk.Scope); rec != nil {
				res.Scope = ovInt(rec, "c")
			}
			if rec := readSingle(ctx, session, chk.Violation); rec != nil {
				res.Violations = ovInt(rec, "c")
			}
			switch {
			case res.Scope == 0:
				res.Status = "no_data"
			case res.Violations > 0:
				res.Status = "fail"
				res.Sample = policySample(ctx, session, chk.Sample)
			default:
				res.Status = "pass"
			}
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

// policySample runs a check's sample query and returns up to a few offending assets.
func policySample(ctx context.Context, session neo4j.SessionWithContext, q string) []map[string]string {
	out := []map[string]string{}
	res, err := session.Run(ctx, q, nil)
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
			    p.severity=$severity, p.enabled=$enabled, p.check_kind=$check_kind, p.updated_at=TIMESTAMP()`,
			map[string]interface{}{
				"id": id, "name": it.Name, "description": it.Description,
				"category": it.Category, "severity": sev, "enabled": enabled,
				"check_kind": it.CheckKind,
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
