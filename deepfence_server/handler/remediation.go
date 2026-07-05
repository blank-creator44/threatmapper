package handler

import (
	"fmt"
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// remediationStatuses is the allowed lifecycle for a remediation task.
var remediationStatuses = map[string]bool{
	"open":          true,
	"in_progress":   true,
	"resolved":      true,
	"risk_accepted": true,
	"wont_fix":      true,
}

// RemediationTask is one tracked finding→fix lifecycle item. Stored as a
// RemediationTask node in neo4j keyed by the finding id, so it survives
// rescans that rewrite the underlying finding node (see docs/adr/0003).
type RemediationTask struct {
	ID          string `json:"finding_id"`
	FindingType string `json:"finding_type"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	RiskScore   int64  `json:"risk_score"`
	Status      string `json:"status"`
	Assignee    string `json:"assignee"`
	Fix         string `json:"fix"`
	Notes       string `json:"notes"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// UpsertRemediationRequest creates or updates a remediation task. The frontend
// sends the full task on every write.
type UpsertRemediationRequest struct {
	FindingID   string `json:"finding_id" validate:"required" required:"true"`
	FindingType string `json:"finding_type"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	RiskScore   int64  `json:"risk_score"`
	Status      string `json:"status"`
	Assignee    string `json:"assignee"`
	Fix         string `json:"fix"`
	Notes       string `json:"notes"`
}

// ListRemediationsRequest optionally filters by status.
type ListRemediationsRequest struct {
	Status string `json:"status"`
}

// RemediationListResponse is the remediation board payload.
type RemediationListResponse struct {
	Counts map[string]int64  `json:"counts"`
	Tasks  []RemediationTask `json:"tasks"`
}

// UpsertRemediation creates or updates a remediation task for a finding.
func (h *Handler) UpsertRemediation(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req UpsertRemediationRequest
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
	if !remediationStatuses[req.Status] {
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

	_, err = session.Run(ctx, `
		MERGE (t:RemediationTask{id: $id})
		ON CREATE SET t.created_at = TIMESTAMP()
		SET t.finding_type = $finding_type, t.title = $title, t.severity = $severity,
		    t.risk_score = $risk_score, t.status = $status, t.assignee = $assignee,
		    t.fix = $fix, t.notes = $notes, t.updated_at = TIMESTAMP()`,
		map[string]interface{}{
			"id": req.FindingID, "finding_type": req.FindingType, "title": req.Title,
			"severity": req.Severity, "risk_score": req.RiskScore, "status": req.Status,
			"assignee": req.Assignee, "fix": req.Fix, "notes": req.Notes,
		})
	if err != nil {
		log.Error().Msgf("upsert remediation: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ListRemediations returns remediation tasks (optionally filtered by status)
// plus per-status counts for the board columns.
func (h *Handler) ListRemediations(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req ListRemediationsRequest
	// body is optional — ignore decode errors and treat as "all".
	_ = httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req)

	resp := RemediationListResponse{Counts: map[string]int64{}, Tasks: []RemediationTask{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if res, err := session.Run(ctx, `
		MATCH (t:RemediationTask)
		RETURN t.status AS status, count(*) AS c`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.Counts[recStr(rec, "status")] = ovInt(rec, "c")
			}
		}
	}

	query := `MATCH (t:RemediationTask)`
	params := map[string]interface{}{}
	if req.Status != "" {
		query += ` WHERE t.status = $status`
		params["status"] = req.Status
	}
	query += `
		RETURN t.id AS id, coalesce(t.finding_type,'') AS finding_type,
		       coalesce(t.title,'') AS title, coalesce(t.severity,'') AS severity,
		       coalesce(t.risk_score,0) AS risk_score, coalesce(t.status,'open') AS status,
		       coalesce(t.assignee,'') AS assignee, coalesce(t.fix,'') AS fix,
		       coalesce(t.notes,'') AS notes, coalesce(t.created_at,0) AS created_at,
		       coalesce(t.updated_at,0) AS updated_at
		ORDER BY risk_score DESC, updated_at DESC LIMIT 500`

	if res, err := session.Run(ctx, query, params); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.Tasks = append(resp.Tasks, RemediationTask{
					ID:          recStr(rec, "id"),
					FindingType: recStr(rec, "finding_type"),
					Title:       recStr(rec, "title"),
					Severity:    recStr(rec, "severity"),
					RiskScore:   ovInt(rec, "risk_score"),
					Status:      recStr(rec, "status"),
					Assignee:    recStr(rec, "assignee"),
					Fix:         recStr(rec, "fix"),
					Notes:       recStr(rec, "notes"),
					CreatedAt:   ovInt(rec, "created_at"),
					UpdatedAt:   ovInt(rec, "updated_at"),
				})
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
