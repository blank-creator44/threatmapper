package handler

import (
	"context"
	"fmt"
	"hash/fnv"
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

// Issue is one normalized finding for the unified inbox. ID is a stable hash of
// (source,title,entity) so triage state (status/assignee) sticks across refreshes.
type Issue struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Entity    string `json:"entity"`
	Detail    string `json:"detail"`
	RiskScore int64  `json:"risk_score"`
	Status    string `json:"status"`
	Assignee  string `json:"assignee"`
}

// IssuesResponse is the unified issues payload.
type IssuesResponse struct {
	Critical int64   `json:"critical"`
	High     int64   `json:"high"`
	Medium   int64   `json:"medium"`
	Low      int64   `json:"low"`
	Open     int64   `json:"open"`
	Issues   []Issue `json:"issues"`
}

// issueID is a stable identifier derived from the finding's identity so that
// triage state persists even though issues are recomputed on every request.
func issueID(parts ...string) string {
	h := fnv.New64a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return fmt.Sprintf("iss-%x", h.Sum64())
}

var issueStatuses = map[string]bool{
	"open": true, "in_progress": true, "resolved": true, "risk_accepted": true,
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

	// merge persisted triage state (status/assignee) by issue id
	states := loadIssueStates(ctx, session)
	for i := range resp.Issues {
		st, ok := states[resp.Issues[i].ID]
		if !ok {
			resp.Issues[i].Status = "open"
			continue
		}
		resp.Issues[i].Status = st[0]
		resp.Issues[i].Assignee = st[1]
	}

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
		if is.Status != "resolved" && is.Status != "risk_accepted" {
			resp.Open++
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// loadIssueStates returns id -> [status, assignee] for all triaged issues.
func loadIssueStates(ctx context.Context, session neo4j.SessionWithContext) map[string][2]string {
	states := map[string][2]string{}
	res, err := session.Run(ctx,
		`MATCH (s:IssueState) RETURN s.id AS id, coalesce(s.status,'open') AS status, coalesce(s.assignee,'') AS assignee`, nil)
	if err != nil {
		return states
	}
	if recs, err := res.Collect(ctx); err == nil {
		for _, rec := range recs {
			states[recStr(rec, "id")] = [2]string{recStr(rec, "status"), recStr(rec, "assignee")}
		}
	}
	return states
}

// IssueUpdateRequest sets triage state on one issue.
type IssueUpdateRequest struct {
	ID       string `json:"id" validate:"required" required:"true"`
	Status   string `json:"status"`
	Assignee string `json:"assignee"`
}

// UpdateIssue persists status/assignee for an issue as an IssueState node. This
// state is user triage data (never demo_seed) and survives issue recomputation.
func (h *Handler) UpdateIssue(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req IssueUpdateRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	if req.Status == "" {
		req.Status = "open"
	}
	if !issueStatuses[req.Status] {
		h.respondError(&BadDecoding{fmt.Errorf("invalid status %q", req.Status)}, w)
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

	if _, err := session.Run(ctx, `
		MERGE (s:IssueState{id:$id})
		SET s.status=$status, s.assignee=$assignee, s.updated_at=TIMESTAMP()`,
		map[string]interface{}{"id": req.ID, "status": req.Status, "assignee": req.Assignee}); err != nil {
		log.Error().Msgf("update issue: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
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

	// Vulnerabilities — scored by unified risk when available, else surfaced by
	// severity (real scan data often has no df_risk_score yet). Ranked risk-first.
	collect(`MATCH (v:Vulnerability)
		WHERE coalesce(v.df_risk_score,0) > 0 OR toLower(coalesce(v.cve_severity,'')) IN ['critical','high']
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

	// Policy — enabled policies with an automated check that are currently failing.
	issues = append(issues, collectPolicyIssues(ctx, session)...)

	// stable id per finding so triage state persists across recomputation
	for i := range issues {
		issues[i].ID = issueID(issues[i].Source, issues[i].Title, issues[i].Entity)
	}
	return issues
}

// collectPolicyIssues evaluates enabled, check-backed policies and emits an issue
// for each one that has violations. Reuses the curated policyChecks registry.
func collectPolicyIssues(ctx context.Context, session neo4j.SessionWithContext) []Issue {
	out := []Issue{}
	res, err := session.Run(ctx, `
		MATCH (p:SecurityPolicy)
		WHERE coalesce(p.enabled,true)=true AND (coalesce(p.check_kind,'')<>'' OR coalesce(p.rule_target,'')<>'')
		RETURN p.id AS id, coalesce(p.name,'') AS name, coalesce(p.severity,'medium') AS sev,
		       coalesce(p.check_kind,'') AS kind, coalesce(p.rule_target,'') AS rt,
		       coalesce(p.rule_field,'') AS rf, coalesce(p.rule_op,'') AS ro, coalesce(p.rule_value,'') AS rv`, nil)
	if err != nil {
		return out
	}
	recs, err := res.Collect(ctx) // consume before running nested queries on the session
	if err != nil {
		return out
	}
	for _, rec := range recs {
		status, _, viol, _ := evalPolicyGraph(ctx, session,
			recStr(rec, "kind"), recStr(rec, "rt"), recStr(rec, "rf"), recStr(rec, "ro"), recStr(rec, "rv"))
		if status != "fail" {
			continue
		}
		sev := recStr(rec, "sev")
		out = append(out, Issue{
			Source: "Policy", Title: recStr(rec, "name"), Severity: sev,
			Entity: fmt.Sprintf("%d violating asset(s)", viol), Detail: "policy violation",
			RiskScore: sevScore(sev),
		})
	}
	return out
}
