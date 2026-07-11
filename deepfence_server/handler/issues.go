package handler

import (
	"context"
	"net/http"
	"sort"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Unified Issues — the single pane of glass. Aggregates findings from every
// module (posture, exposure, threat/IOC, toxic combinations, vulnerabilities,
// runtime) into one prioritized, filterable list. POST /deepfence/lookup/issues.

// Issue is one normalized finding for the unified inbox.
type Issue struct {
	Source    string `json:"source"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Entity    string `json:"entity"`
	Detail    string `json:"detail"`
	RiskScore int64  `json:"risk_score"`
}

// IssuesResponse is the unified issues payload.
type IssuesResponse struct {
	Critical int64   `json:"critical"`
	High     int64   `json:"high"`
	Medium   int64   `json:"medium"`
	Low      int64   `json:"low"`
	Issues   []Issue `json:"issues"`
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

func sevScore(s string) int64 {
	switch s {
	case "critical":
		return 90
	case "high":
		return 70
	case "medium":
		return 50
	default:
		return 30
	}
}

// GetIssues aggregates and ranks findings across all modules.
func (h *Handler) GetIssues(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := IssuesResponse{Issues: []Issue{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	resp.Issues = collectAllIssues(ctx, session)

	// rank: severity, then risk desc.
	sort.SliceStable(resp.Issues, func(i, j int) bool {
		ri, rj := sevRank(resp.Issues[i].Severity), sevRank(resp.Issues[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return resp.Issues[i].RiskScore > resp.Issues[j].RiskScore
	})
	for _, is := range resp.Issues {
		switch is.Severity {
		case "critical":
			resp.Critical++
		case "high":
			resp.High++
		case "medium":
			resp.Medium++
		default:
			resp.Low++
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// collectAllIssues runs the cross-module finding queries against an open read
// session and returns the normalized (unsorted) issue list. Shared by the
// unified Issues inbox and the automation-rules evaluator so both see the same
// findings. Callers own sorting / roll-up.
func collectAllIssues(ctx context.Context, session neo4j.SessionWithContext) []Issue {
	issues := []Issue{}

	collect := func(query string, params map[string]interface{}, fn func(rec *neo4j.Record) Issue) {
		res, err := session.Run(ctx, query, params)
		if err != nil {
			log.Warn().Msgf("issues query: %v", err)
			return
		}
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				issues = append(issues, fn(rec))
			}
		}
	}

	// Posture — top failing controls (noise-filtered), grouped.
	collect(`MATCH (c:CloudCompliance) WHERE c.status='alarm'
		AND NOT (c.title CONTAINS 'managed policies should be attached' OR c.title CONTAINS 'policy should be in use')
		RETURN coalesce(c.title, c.control_id, '') AS control, coalesce(c.severity,'') AS sev,
		       coalesce(c.service,'') AS service, count(*) AS cnt
		ORDER BY cnt DESC LIMIT 25`, nil, func(rec *neo4j.Record) Issue {
		sev := recStr(rec, "sev")
		if sev == "" {
			sev = "medium"
		}
		return Issue{Source: "Posture", Title: recStr(rec, "control"), Severity: sev,
			Entity: recStr(rec, "service"), Detail: "failing controls", RiskScore: sevScore(sev)}
	})

	// Exposure — publicly-reachable assets.
	collect(`MATCH (r:CloudResource)
		WHERE coalesce(r.public_ip_address,'')<>'' OR r.bucket_policy_is_public=true
		RETURN coalesce(r.node_name,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 50`,
		nil, func(rec *neo4j.Record) Issue {
			return Issue{Source: "Exposure", Title: "Publicly-reachable asset", Severity: "high",
				Entity: recStr(rec, "name"), Detail: recStr(rec, "type"), RiskScore: 75}
		})

	// Threat — malware IOC matches.
	collect(`MATCH (a)-[:MATCHES_IOC]->(m:MalwareIOC)
		RETURN coalesce(a.node_name,a.node_id,a.public_ip_address,'') AS name, coalesce(m.malware,'') AS malware LIMIT 50`,
		nil, func(rec *neo4j.Record) Issue {
			return Issue{Source: "Threat", Title: "Malware IOC match", Severity: "critical",
				Entity: recStr(rec, "name"), Detail: recStr(rec, "malware"), RiskScore: 96}
		})

	// Vulnerabilities — scored, ranked by unified risk.
	collect(`MATCH (v:Vulnerability) WHERE coalesce(v.df_risk_score,0) > 0
		RETURN v.cve_id AS cve, coalesce(v.cve_severity,'medium') AS sev, coalesce(v.df_risk_score,0) AS risk
		ORDER BY risk DESC LIMIT 50`, nil, func(rec *neo4j.Record) Issue {
		return Issue{Source: "Vulnerability", Title: recStr(rec, "cve"), Severity: recStr(rec, "sev"),
			Entity: recStr(rec, "cve"), Detail: "exploitable vulnerability", RiskScore: ovInt(rec, "risk")}
	})

	// Runtime — CDR alerts.
	collect(`MATCH (a:RuntimeAlert) WHERE coalesce(a.status,'open') <> 'resolved'
		RETURN coalesce(a.title,'') AS title, coalesce(a.severity,'high') AS sev, coalesce(a.host,'') AS host LIMIT 50`,
		nil, func(rec *neo4j.Record) Issue {
			sev := recStr(rec, "sev")
			return Issue{Source: "Runtime", Title: recStr(rec, "title"), Severity: sev,
				Entity: recStr(rec, "host"), Detail: "runtime detection", RiskScore: sevScore(sev)}
		})

	return issues
}
