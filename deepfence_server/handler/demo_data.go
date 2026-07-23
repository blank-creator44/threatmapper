package handler

import (
	"context"
	"fmt"
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Demo data mode — seeds a coherent synthetic AWS environment so every module
// (posture, exposure, CIEM, DSPM, toxic combinations, attack paths, vulns,
// secrets, compliance, issues) shows realistic data with no real cloud account
// connected. Everything carries demo_seed=true so it can be wiped cleanly and
// never mixes with real findings. POST /deepfence/lookup/demo/{status,enable,disable}.

const demoAccount = "123456789012"

// DemoStatus reports whether demo data is currently seeded.
func (h *Handler) DemoStatus(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()
	session, closeFn, err := h.demoSession(ctx, neo4j.AccessModeRead)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer closeFn()

	var count int64
	if rec := readSingle(ctx, session, `MATCH (n) WHERE n.demo_seed = true RETURN count(n) AS c`); rec != nil {
		count = ovInt(rec, "c")
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"enabled":    count > 0,
		"node_count": count,
	})
}

// EnableDemo wipes any prior demo data then seeds a fresh synthetic environment.
func (h *Handler) EnableDemo(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()
	session, closeFn, err := h.demoSession(ctx, neo4j.AccessModeWrite)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer closeFn()

	demoWipe(ctx, session)
	if err := demoSeed(ctx, session); err != nil {
		log.Error().Msgf("demo seed: %v", err)
		http.Error(w, "seed failed", http.StatusInternalServerError)
		return
	}

	var count int64
	if rec := readSingle(ctx, session, `MATCH (n) WHERE n.demo_seed = true RETURN count(n) AS c`); rec != nil {
		count = ovInt(rec, "c")
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]interface{}{"enabled": true, "node_count": count})
}

// DisableDemo removes all demo data.
func (h *Handler) DisableDemo(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()
	session, closeFn, err := h.demoSession(ctx, neo4j.AccessModeWrite)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer closeFn()

	demoWipe(ctx, session)
	_ = httpext.JSON(w, http.StatusOK, map[string]interface{}{"enabled": false, "node_count": 0})
}

func (h *Handler) demoSession(ctx context.Context, mode neo4j.AccessMode) (neo4j.SessionWithContext, func(), error) {
	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		return nil, nil, err
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: mode})
	return session, func() { session.Close(ctx) }, nil
}

// demoWipe deletes every node tagged as demo data (relationships go with them).
func demoWipe(ctx context.Context, session neo4j.SessionWithContext) {
	if _, err := session.Run(ctx,
		`MATCH (n) WHERE n.demo_seed = true DETACH DELETE n`, nil); err != nil {
		log.Warn().Msgf("demo wipe: %v", err)
	}
}

// demoSeed creates the synthetic environment. Each block UNWINDs a parameter
// array so the data stays readable and easy to tune.
func demoSeed(ctx context.Context, session neo4j.SessionWithContext) error {
	run := func(q string, params map[string]interface{}) error {
		_, err := session.Run(ctx, q, params)
		return err
	}

	// account node — MUST set active (bool) + updated_at: the stock posture
	// providers/accounts queries do an unchecked record.Values[..].(bool) on
	// m.active and would panic if it were nil (breaks the main dashboard).
	if err := run(`MERGE (n:CloudNode{node_id:$id}) SET n.demo_seed=true, n.node_name=$name,
		n.cloud_provider='aws', n.account_id=$id, n.active=true, n.updated_at=TIMESTAMP(),
		n.cloud_compliance_latest_scan_id='', n.cloud_compliance_latest_scan_status=''`,
		map[string]interface{}{"id": demoAccount, "name": "kyro9-demo (AWS)"}); err != nil {
		return err
	}

	if err := run(`UNWIND $rows AS row
		CREATE (r:CloudResource) SET r += row, r.demo_seed=true`,
		map[string]interface{}{"rows": demoResources()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (i:CloudIAMIdentity) SET i += row, i.demo_seed=true`,
		map[string]interface{}{"rows": demoIdentities()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (v:Vulnerability) SET v += row, v.demo_seed=true`,
		map[string]interface{}{"rows": demoVulns()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (s:Secret) SET s += row, s.demo_seed=true`,
		map[string]interface{}{"rows": demoSecrets()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (c:CloudCompliance) SET c += row, c.demo_seed=true`,
		map[string]interface{}{"rows": demoCompliance()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (b:BusinessContext) SET b += row, b.demo_seed=true`,
		map[string]interface{}{"rows": demoBusinessContext()}); err != nil {
		return err
	}
	if err := run(`UNWIND $rows AS row
		CREATE (s:ComplianceSnapshot) SET s += row, s.demo_seed=true`,
		map[string]interface{}{"rows": demoSnapshots()}); err != nil {
		return err
	}

	// malware IOC + matches to flagged resources
	if err := run(`MERGE (m:MalwareIOC{node_id:'demo-ioc-cobaltstrike'})
		SET m.demo_seed=true, m.malware='CobaltStrike Beacon', m.severity='critical'`, nil); err != nil {
		return err
	}
	if err := run(`MATCH (r:CloudResource) WHERE r.demo_seed=true AND r.malware_ioc_match=true
		MATCH (m:MalwareIOC{node_id:'demo-ioc-cobaltstrike'})
		MERGE (r)-[:MATCHES_IOC]->(m)`, nil); err != nil {
		return err
	}
	return nil
}

func demoResources() []map[string]interface{} {
	regions := []string{"us-east-1", "us-west-2", "eu-west-1"}
	out := []map[string]interface{}{}
	add := func(id, name, typ string, extra map[string]interface{}) {
		row := map[string]interface{}{
			"node_id": "demo-" + id, "node_name": name, "resource_id": id,
			"node_type": typ, "account_id": demoAccount,
			"cloud_region": regions[len(out)%len(regions)],
		}
		for k, v := range extra {
			row[k] = v
		}
		out = append(out, row)
	}
	P := func(m map[string]interface{}) map[string]interface{} { return m }

	// --- topology linkage (so the Data-Flow map renders VPC→Subnet→resource + SG membership) ---
	const vpcProd, vpcStg = "vpc-prod-01", "vpc-staging-01"
	const subPub, subPriv, subStg = "subnet-pub-1a", "subnet-priv-1a", "subnet-stg-1a"
	// helper: merge topology fields into a resource's extra map
	T := func(vpc, subnet, sgJSON string, m map[string]interface{}) map[string]interface{} {
		if vpc != "" {
			m["vpc_id"] = vpc
		}
		if subnet != "" {
			m["subnet_id"] = subnet
		}
		if sgJSON != "" {
			m["vpc_security_group_ids"] = sgJSON
		}
		return m
	}

	// storage — 2 public, 1 unencrypted, most without versioning (S3 is regional: no VPC)
	add("s3-prod-backups", "prod-backups", "aws_s3_bucket", P(map[string]interface{}{"bucket_policy_is_public": true, "is_encrypted": false, "versioning_enabled": false}))
	add("s3-public-web-assets", "public-web-assets", "aws_s3_bucket", P(map[string]interface{}{"bucket_policy_is_public": true, "malware_ioc_match": true, "versioning_enabled": false}))
	add("s3-app-logs", "app-logs", "aws_s3_bucket", P(map[string]interface{}{"is_encrypted": false, "versioning_enabled": false}))
	add("s3-terraform-state", "terraform-state", "aws_s3_bucket", P(map[string]interface{}{"is_encrypted": true, "versioning_enabled": true}))
	// compute — public web tier in the public subnet, app tier in the private subnet
	add("i-0a1b2c3web01", "web-01", "aws_ec2_instance", T(vpcProd, subPub, `["sg-web-public"]`, map[string]interface{}{"public_ip_address": "52.14.22.9"}))
	add("i-0a1b2c3web02", "web-02", "aws_ec2_instance", T(vpcProd, subPub, `["sg-web-public"]`, map[string]interface{}{"public_ip_address": "52.14.22.10"}))
	add("i-0a1b2c3bastion", "bastion", "aws_ec2_instance", T(vpcProd, subPub, `["sg-ssh-any"]`, map[string]interface{}{"public_ip_address": "3.88.140.2", "malware_ioc_match": true}))
	add("i-0a1b2c3app01", "app-01", "aws_ec2_instance", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{"private_ip_address": "10.0.2.11"}))
	add("i-0a1b2c3app02", "app-02", "aws_ec2_instance", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{"private_ip_address": "10.0.2.12"}))
	// databases — in the private subnet, reached from the app SG
	add("db-prod-orders", "prod-orders", "aws_rds_db_instance", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{"is_encrypted": false, "storage_encrypted": false, "publicly_accessible": false, "engine": "postgres"}))
	add("db-prod-users", "prod-users", "aws_rds_db_instance", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{"is_encrypted": false, "storage_encrypted": false, "publicly_accessible": false, "engine": "mysql"}))
	add("db-analytics", "analytics", "aws_rds_db_instance", T(vpcStg, subStg, `["sg-internal"]`, map[string]interface{}{"is_encrypted": true, "storage_encrypted": true, "publicly_accessible": false, "engine": "postgres"}))
	// legacy misconfigured instance — publicly accessible from the public subnet
	add("db-legacy-public", "legacy-public", "aws_rds_db_instance", T(vpcProd, subPub, `["sg-web-public"]`, map[string]interface{}{"is_encrypted": true, "storage_encrypted": true, "publicly_accessible": true, "engine": "mysql", "public_ip_address": "52.14.22.20"}))
	// security groups — 2 open ingress (belong to the prod VPC)
	add("sg-web-public", "web-public", "aws_vpc_security_group", T(vpcProd, "", "", map[string]interface{}{"is_ingress_open": true, "group_id": "sg-web-public"}))
	add("sg-ssh-any", "ssh-any", "aws_vpc_security_group", T(vpcProd, "", "", map[string]interface{}{"is_ingress_open": true, "group_id": "sg-ssh-any"}))
	add("sg-internal", "internal", "aws_vpc_security_group", T(vpcProd, "", "", map[string]interface{}{"is_ingress_open": false, "group_id": "sg-internal"}))
	// security-group RULES (aws_vpc_security_group_rule) — real port/protocol/cidr data,
	// so Data-Flow's VERIFIED-exposure detection has something genuine to find. sg-internal
	// deliberately gets NO 0.0.0.0/0 rule, so the private tier stays HEURISTIC-only, not
	// verified — the honest, realistic outcome for a properly-segmented private subnet.
	addRule := func(id, groupID string, fromPort, toPort int64, proto, cidr string) {
		add(id, id, "aws_vpc_security_group_rule", map[string]interface{}{
			"group_id": groupID, "from_port": fromPort, "to_port": toPort,
			"ip_protocol": proto, "cidr_ipv4": cidr, "is_egress": false,
		})
	}
	addRule("sgr-web-http", "sg-web-public", 80, 80, "tcp", "0.0.0.0/0")
	addRule("sgr-web-https", "sg-web-public", 443, 443, "tcp", "0.0.0.0/0")
	addRule("sgr-ssh-any", "sg-ssh-any", 22, 22, "tcp", "0.0.0.0/0")
	addRule("sgr-internal-vpc", "sg-internal", 0, 65535, "tcp", "10.0.0.0/16")
	// volumes — attached to prod instances (private subnet)
	add("vol-0f1prod01", "prod-vol-01", "aws_ebs_volume", T(vpcProd, subPriv, "", map[string]interface{}{"is_encrypted": false}))
	add("vol-0f1prod02", "prod-vol-02", "aws_ebs_volume", T(vpcProd, subPriv, "", map[string]interface{}{"is_encrypted": true}))
	// serverless / misc — lambdas VPC-attached to the private subnet
	add("fn-image-resize", "image-resize", "aws_lambda_function", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{}))
	add("fn-auth-callback", "auth-callback", "aws_lambda_function", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{}))
	add("elb-public-api", "public-api", "aws_elb_application_load_balancer", T(vpcProd, subPub, `["sg-web-public"]`, map[string]interface{}{"public_ip_address": "34.201.9.44"}))
	add("ecr-app-images", "app-images", "aws_ecr_repository", P(map[string]interface{}{}))
	add("kms-prod-key", "prod-key", "aws_kms_key", P(map[string]interface{}{"key_rotation_enabled": false, "key_state": "Enabled"}))
	add("kms-app-key", "app-key", "aws_kms_key", P(map[string]interface{}{"key_rotation_enabled": true, "key_state": "Enabled"}))
	add("trail-main", "main-trail", "aws_cloudtrail_trail", P(map[string]interface{}{"is_logging": true, "is_multi_region_trail": false, "log_file_validation_enabled": false}))
	add("guardduty-main", "main-detector", "aws_guardduty_detector", P(map[string]interface{}{"status": "DISABLED"}))
	add("sqs-jobs", "jobs", "aws_sqs_queue", P(map[string]interface{}{}))
	add("sns-alerts", "alerts", "aws_sns_topic", P(map[string]interface{}{}))
	add("dynamodb-sessions", "sessions", "aws_dynamodb_table", P(map[string]interface{}{"is_encrypted": true}))
	add("efs-shared", "shared", "aws_efs_file_system", T(vpcProd, subPriv, `["sg-internal"]`, map[string]interface{}{"is_encrypted": false}))
	add("redshift-warehouse", "warehouse", "aws_redshift_cluster", T(vpcStg, subStg, `["sg-internal"]`, map[string]interface{}{"public_ip_address": "18.2.14.7", "is_encrypted": false}))
	add("cloudfront-cdn", "cdn", "aws_cloudfront_distribution", P(map[string]interface{}{}))
	return out
}

func demoIdentities() []map[string]interface{} {
	mk := func(name, typ string, admin, wildcard, mfa, toxic bool, risk int64) map[string]interface{} {
		return map[string]interface{}{
			"arn":  fmt.Sprintf("arn:aws:iam::%s:%s/%s", demoAccount, typ, name),
			"name": name, "identity_type": typ, "account_id": demoAccount,
			"is_admin": admin, "has_wildcard": wildcard, "mfa_enabled": mfa,
			"directly_attached": wildcard, "toxic": toxic, "ciem_risk_score": risk,
		}
	}
	return []map[string]interface{}{
		mk("root", "user", true, true, false, true, 99),
		mk("ci-deploy-bot", "role", true, true, false, true, 92),
		mk("alice-admin", "user", true, false, false, true, 78),
		mk("bob-devops", "user", true, false, true, false, 55),
		mk("terraform-exec", "role", true, true, false, true, 88),
		mk("readonly-audit", "user", false, false, true, false, 12),
		mk("lambda-image-resize", "role", false, true, false, false, 40),
		mk("s3-backup-svc", "role", false, false, false, false, 25),
	}
}

func demoVulns() []map[string]interface{} {
	sevs := []string{"critical", "high", "medium", "low"}
	pkgs := []string{"openssl", "log4j-core", "libcurl", "glibc", "spring-core", "lodash", "nginx", "kernel"}
	out := []map[string]interface{}{}
	for i := 0; i < 45; i++ {
		sev := sevs[i%4]
		var cvss float64
		switch sev {
		case "critical":
			cvss = 9.1
		case "high":
			cvss = 7.8
		case "medium":
			cvss = 5.4
		default:
			cvss = 3.1
		}
		row := map[string]interface{}{
			"cve_id":              fmt.Sprintf("CVE-2024-%04d", 1000+i),
			"cve_severity":        sev,
			"cve_cvss_score":      cvss,
			"df_risk_score":       int64(40 + (i*13)%60),
			"epss_score":          float64((i*7)%95) / 100.0,
			"cisa_kev":            i%5 == 0,
			"vulncheck_kev":       i%7 == 0,
			"known_ransomware":    i%11 == 0,
			"has_live_connection": i%3 == 0,
			"package":             pkgs[i%len(pkgs)],
		}
		out = append(out, row)
	}
	return out
}

func demoSecrets() []map[string]interface{} {
	mk := func(id, name, level string) map[string]interface{} {
		return map[string]interface{}{"node_id": "demo-" + id, "name": name, "level": level}
	}
	return []map[string]interface{}{
		mk("sec-aws-key", "AWS Access Key ID", "high"),
		mk("sec-db-pass", "Postgres connection string", "high"),
		mk("sec-stripe", "Stripe live secret key", "critical"),
		mk("sec-jwt", "Hardcoded JWT signing secret", "medium"),
		mk("sec-github-pat", "GitHub personal access token", "high"),
	}
}

func demoCompliance() []map[string]interface{} {
	frameworks := []string{"cis_aws", "pci_dss", "soc2", "hipaa", "nist_csf"}
	services := []string{"s3", "iam", "ec2", "rds", "vpc", "kms", "cloudtrail", "lambda"}
	sevs := []string{"critical", "high", "medium", "low"}
	out := []map[string]interface{}{}
	n := 0
	for _, fw := range frameworks {
		for c := 0; c < 22; c++ {
			// ~55% alarm to yield a believable (low) compliance %
			status := "ok"
			if c%20 < 11 {
				status = "alarm"
			} else if c%20 < 13 {
				status = "info"
			}
			out = append(out, map[string]interface{}{
				"control_id":            fmt.Sprintf("%s-%d.%d", fw, (c%9)+1, c),
				"title":                 fmt.Sprintf("%s control %d", services[c%len(services)], c),
				"service":               services[c%len(services)],
				"severity":              sevs[c%4],
				"status":                status,
				"compliance_check_type": fw,
			})
			n++
		}
	}
	return out
}

func demoBusinessContext() []map[string]interface{} {
	mk := func(assetID, name string, value int64, crown bool, sens string) map[string]interface{} {
		return map[string]interface{}{
			"asset_id": "demo-" + assetID, "asset_name": name, "business_value": value,
			"crown_jewel": crown, "data_sensitivity": sens, "updated_at": int64(1751000000000),
		}
	}
	return []map[string]interface{}{
		mk("db-prod-users", "prod-users", 950000, true, "PII"),
		mk("db-prod-orders", "prod-orders", 720000, true, "financial"),
		mk("s3-prod-backups", "prod-backups", 400000, false, "confidential"),
	}
}

func demoSnapshots() []map[string]interface{} {
	frameworks := []string{"cis_aws", "pci_dss", "soc2", "hipaa", "nist_csf"}
	base := int64(1751000000000)
	day := int64(86400000)
	out := []map[string]interface{}{}
	for _, fw := range frameworks {
		// a gently improving 4-point trend per framework
		for t := 0; t < 4; t++ {
			out = append(out, map[string]interface{}{
				"framework": fw,
				"score":     int64(38 + t*4 + len(fw)%5),
				"ts":        base + int64(t*7)*day,
			})
		}
	}
	return out
}
