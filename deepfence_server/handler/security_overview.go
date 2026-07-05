package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// OverviewFinding is a top posture finding (grouped control) for the overview.
type OverviewFinding struct {
	Control  string `json:"control"`
	Service  string `json:"service"`
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

// OverviewIdentity is a top CIEM identity for the overview.
type OverviewIdentity struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	RiskScore int64  `json:"risk_score"`
	Toxic     bool   `json:"toxic"`
	IsAdmin   bool   `json:"is_admin"`
}

// SecurityOverviewResponse fuses posture + CIEM + inventory + exposure +
// remediation into one executive risk view, with an overall security grade.
type SecurityOverviewResponse struct {
	PostureAlarm        int64              `json:"posture_alarm"`
	PostureOk           int64              `json:"posture_ok"`
	PostureSkip         int64              `json:"posture_skip"`
	PostureInfo         int64              `json:"posture_info"`
	CompliancePercent   float64            `json:"compliance_percent"`
	IdentitiesTotal     int64              `json:"identities_total"`
	IdentitiesToxic     int64              `json:"identities_toxic"`
	IdentitiesAdmin     int64              `json:"identities_admin"`
	CloudResources      int64              `json:"cloud_resources"`
	CloudAccounts       int64              `json:"cloud_accounts"`
	ExposedAssets       int64              `json:"exposed_assets"`
	IOCMatches          int64              `json:"ioc_matches"`
	RemediationOpen     int64              `json:"remediation_open"`
	RemediationResolved int64              `json:"remediation_resolved"`
	SecurityScore       int64              `json:"security_score"`
	Grade               string             `json:"grade"`
	TopFindings         []OverviewFinding  `json:"top_findings"`
	TopIdentities       []OverviewIdentity `json:"top_identities"`
}

// gradeFor maps a 0-100 security score to a letter grade.
func gradeFor(score int64) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func ovInt(rec *neo4j.Record, k string) int64 {
	if v, ok := rec.Get(k); ok {
		if i, ok := v.(int64); ok {
			return i
		}
	}
	return 0
}

// GetSecurityOverview returns a single prioritized risk view across posture
// compliance, CIEM identities, and cloud inventory.
func (h *Handler) GetSecurityOverview(w http.ResponseWriter, r *http.Request) {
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

	resp := SecurityOverviewResponse{TopFindings: []OverviewFinding{}, TopIdentities: []OverviewIdentity{}}

	single := func(query string) *neo4j.Record {
		res, err := session.Run(ctx, query, nil)
		if err != nil {
			log.Warn().Msgf("overview query: %v", err)
			return nil
		}
		rec, err := res.Single(ctx)
		if err != nil {
			return nil
		}
		return rec
	}

	if rec := single(`MATCH (c:CloudCompliance)
		RETURN sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS alarm,
		       sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS ok,
		       sum(CASE WHEN c.status='skip' THEN 1 ELSE 0 END) AS skip,
		       sum(CASE WHEN c.status='info' THEN 1 ELSE 0 END) AS info`); rec != nil {
		resp.PostureAlarm = ovInt(rec, "alarm")
		resp.PostureOk = ovInt(rec, "ok")
		resp.PostureSkip = ovInt(rec, "skip")
		resp.PostureInfo = ovInt(rec, "info")
		if resp.PostureOk+resp.PostureAlarm > 0 {
			resp.CompliancePercent = float64(resp.PostureOk) / float64(resp.PostureOk+resp.PostureAlarm) * 100.0
		}
	}

	if rec := single(`MATCH (i:CloudIAMIdentity)
		RETURN count(i) AS total,
		       sum(CASE WHEN i.toxic THEN 1 ELSE 0 END) AS toxic,
		       sum(CASE WHEN i.is_admin THEN 1 ELSE 0 END) AS admin`); rec != nil {
		resp.IdentitiesTotal = ovInt(rec, "total")
		resp.IdentitiesToxic = ovInt(rec, "toxic")
		resp.IdentitiesAdmin = ovInt(rec, "admin")
	}

	if rec := single(`MATCH (r:CloudResource) RETURN count(r) AS c`); rec != nil {
		resp.CloudResources = ovInt(rec, "c")
	}
	if rec := single(`MATCH (n:CloudNode) RETURN count(n) AS c`); rec != nil {
		resp.CloudAccounts = ovInt(rec, "c")
	}
	if rec := single(`MATCH (r:CloudResource)
		WHERE coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true
		RETURN count(r) AS c`); rec != nil {
		resp.ExposedAssets = ovInt(rec, "c")
	}
	if rec := single(`MATCH (a)-[:MATCHES_IOC]->(:MalwareIOC) RETURN count(DISTINCT a) AS c`); rec != nil {
		resp.IOCMatches = ovInt(rec, "c")
	}
	if rec := single(`MATCH (t:RemediationTask)
		RETURN sum(CASE WHEN t.status='open' THEN 1 ELSE 0 END) AS open_c,
		       sum(CASE WHEN t.status='resolved' THEN 1 ELSE 0 END) AS resolved_c`); rec != nil {
		resp.RemediationOpen = ovInt(rec, "open_c")
		resp.RemediationResolved = ovInt(rec, "resolved_c")
	}

	// overall security score (0-100, higher = better): start from compliance,
	// penalize for live risk signals (toxic identities, IOC hits, exposure).
	score := resp.CompliancePercent
	score -= float64(resp.IdentitiesToxic) * 5
	score -= float64(resp.IOCMatches) * 10
	score -= float64(resp.ExposedAssets) * 2
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	resp.SecurityScore = int64(score + 0.5)
	resp.Grade = gradeFor(resp.SecurityScore)

	// top posture findings — exclude the AWS-managed-policy noise controls
	if res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance)
		WHERE c.status='alarm'
		  AND NOT (c.title CONTAINS 'managed policies should be attached'
		           OR c.title CONTAINS 'policy should be in use')
		RETURN coalesce(c.title, c.control_id) AS control, coalesce(c.service,'') AS service,
		       coalesce(c.severity,'') AS severity, count(*) AS cnt
		ORDER BY cnt DESC LIMIT 12`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				f := OverviewFinding{Count: ovInt(rec, "cnt")}
				if v, ok := rec.Get("control"); ok {
					f.Control, _ = v.(string)
				}
				if v, ok := rec.Get("service"); ok {
					f.Service, _ = v.(string)
				}
				if v, ok := rec.Get("severity"); ok {
					f.Severity, _ = v.(string)
				}
				resp.TopFindings = append(resp.TopFindings, f)
			}
		}
	}

	// top CIEM identities by risk
	if res, err := session.Run(ctx, `
		MATCH (i:CloudIAMIdentity)
		RETURN i.name AS name, i.identity_type AS type,
		       coalesce(i.ciem_risk_score,0) AS risk,
		       coalesce(i.toxic,false) AS toxic, coalesce(i.is_admin,false) AS admin
		ORDER BY risk DESC LIMIT 8`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				oi := OverviewIdentity{RiskScore: ovInt(rec, "risk")}
				if v, ok := rec.Get("name"); ok {
					oi.Name, _ = v.(string)
				}
				if v, ok := rec.Get("type"); ok {
					oi.Type, _ = v.(string)
				}
				if v, ok := rec.Get("toxic"); ok {
					oi.Toxic, _ = v.(bool)
				}
				if v, ok := rec.Get("admin"); ok {
					oi.IsAdmin, _ = v.(bool)
				}
				resp.TopIdentities = append(resp.TopIdentities, oi)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
