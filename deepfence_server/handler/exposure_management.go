package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ExposedAsset is one publicly-reachable asset (network exposure) — an asset
// with a public IP or a public-access configuration (e.g. public S3 policy).
type ExposedAsset struct {
	NodeID   string `json:"node_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Exposure string `json:"exposure"`
	PublicIP string `json:"public_ip"`
	Account  string `json:"account"`
	Region   string `json:"region"`
	IOCMatch bool   `json:"ioc_match"`
}

// PrioritizedVuln is one vulnerability ranked for patching, with the
// exploitability + reachability signals that justify its priority.
type PrioritizedVuln struct {
	CVE             string  `json:"cve"`
	Severity        string  `json:"severity"`
	CVSS            float64 `json:"cvss"`
	RiskScore       int64   `json:"risk_score"`
	EPSS            float64 `json:"epss"`
	CISAKEV         bool    `json:"cisa_kev"`
	VulnCheckKEV    bool    `json:"vulncheck_kev"`
	KnownRansomware bool    `json:"known_ransomware"`
	Reachable       bool    `json:"reachable"`
}

// ExposureManagementResponse fuses network exposure + patch prioritization
// (with reachability & exploitability) into one view, ranked by real risk.
type ExposureManagementResponse struct {
	InternetExposed int64             `json:"internet_exposed"`
	ExploitableKEV  int64             `json:"exploitable_kev"`
	CriticalRisk    int64             `json:"critical_risk"`
	Reachable       int64             `json:"reachable"`
	ExposedAssets   []ExposedAsset    `json:"exposed_assets"`
	TopVulns        []PrioritizedVuln `json:"top_vulns"`
}

// GetExposureManagement returns prioritized exposures — internet-facing assets
// plus exploitable, reachable vulnerabilities ranked by unified risk score.
// All data is already materialized (cloud inventory + the exploit-intel
// correlation cron); this view just fuses and ranks it.
func (h *Handler) GetExposureManagement(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := ExposureManagementResponse{ExposedAssets: []ExposedAsset{}, TopVulns: []PrioritizedVuln{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// counts
	if rec := readSingle(ctx, session,
		`MATCH (r:CloudResource)
		 WHERE coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true
		 RETURN count(r) AS c`); rec != nil {
		resp.InternetExposed = ovInt(rec, "c")
	}
	if rec := readSingle(ctx, session,
		`MATCH (v:Vulnerability) WHERE coalesce(v.cisa_kev,false) OR coalesce(v.vulncheck_kev,false) RETURN count(v) AS c`); rec != nil {
		resp.ExploitableKEV = ovInt(rec, "c")
	}
	if rec := readSingle(ctx, session,
		`MATCH (v:Vulnerability) WHERE coalesce(v.df_risk_score,0) >= 80 RETURN count(v) AS c`); rec != nil {
		resp.CriticalRisk = ovInt(rec, "c")
	}
	if rec := readSingle(ctx, session,
		`MATCH (v:Vulnerability) WHERE coalesce(v.has_live_connection,false) RETURN count(v) AS c`); rec != nil {
		resp.Reachable = ovInt(rec, "c")
	}

	// publicly-exposed cloud assets — public IP or public-access config
	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		WHERE coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true
		RETURN r.node_id AS node_id,
		       coalesce(r.node_name, r.resource_id, r.node_id, '') AS name,
		       coalesce(r.node_type, '') AS type,
		       coalesce(r.public_ip_address, '') AS public_ip,
		       (CASE WHEN r.bucket_policy_is_public = true THEN 'Public bucket policy'
		             WHEN coalesce(r.public_ip_address,'') <> '' THEN 'Public IP'
		             ELSE 'Public access' END) AS exposure,
		       coalesce(r.account_id, '') AS account,
		       coalesce(r.cloud_region, r.region, '') AS region,
		       coalesce(r.malware_ioc_match, false) AS ioc_match
		ORDER BY ioc_match DESC, type LIMIT 200`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				a := ExposedAsset{
					NodeID:   recStr(rec, "node_id"),
					Name:     recStr(rec, "name"),
					Type:     recStr(rec, "type"),
					Exposure: recStr(rec, "exposure"),
					PublicIP: recStr(rec, "public_ip"),
					Account:  recStr(rec, "account"),
					Region:   recStr(rec, "region"),
				}
				if v, ok := rec.Get("ioc_match"); ok {
					a.IOCMatch, _ = v.(bool)
				}
				resp.ExposedAssets = append(resp.ExposedAssets, a)
			}
		}
	}

	// top exploitable vulnerabilities — patch prioritization by unified risk
	if res, err := session.Run(ctx, `
		MATCH (v:Vulnerability)
		WHERE v.exploit_intel_updated_at IS NOT NULL OR coalesce(v.df_risk_score,0) > 0
		RETURN v.cve_id AS cve, coalesce(v.cve_severity,'') AS severity,
		       coalesce(v.cve_cvss_score,0.0) AS cvss, coalesce(v.df_risk_score,0) AS risk,
		       coalesce(v.epss_score,0.0) AS epss, coalesce(v.cisa_kev,false) AS cisa,
		       coalesce(v.vulncheck_kev,false) AS vc, coalesce(v.known_ransomware,false) AS ransom,
		       coalesce(v.has_live_connection,false) AS reachable
		ORDER BY risk DESC LIMIT 50`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				pv := PrioritizedVuln{
					CVE:       recStr(rec, "cve"),
					Severity:  recStr(rec, "severity"),
					RiskScore: ovInt(rec, "risk"),
				}
				if v, ok := rec.Get("cvss"); ok {
					pv.CVSS, _ = v.(float64)
				}
				if v, ok := rec.Get("epss"); ok {
					pv.EPSS, _ = v.(float64)
				}
				if v, ok := rec.Get("cisa"); ok {
					pv.CISAKEV, _ = v.(bool)
				}
				if v, ok := rec.Get("vc"); ok {
					pv.VulnCheckKEV, _ = v.(bool)
				}
				if v, ok := rec.Get("ransom"); ok {
					pv.KnownRansomware, _ = v.(bool)
				}
				if v, ok := rec.Get("reachable"); ok {
					pv.Reachable, _ = v.(bool)
				}
				resp.TopVulns = append(resp.TopVulns, pv)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
