package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// CI/CD Security Gate & Developer Guardrails — evaluates a repo/PR against the
// enabled Policy Management rules and returns pass/fail + blocking findings.
// This is the endpoint teams wire into GitHub Actions / GitLab CI to block
// risky merges. POST /deepfence/lookup/ci-gate.

// GateResponse is the gate verdict.
type GateResponse struct {
	Repo          string        `json:"repo"`
	Ref           string        `json:"ref"`
	Pass          bool          `json:"pass"`
	Score         int           `json:"score"`
	FilesScanned  int           `json:"files_scanned"`
	Critical      int           `json:"critical"`
	High          int           `json:"high"`
	Medium        int           `json:"medium"`
	Low           int           `json:"low"`
	Blocking      []RepoFinding `json:"blocking"`
	FailOn        string        `json:"fail_on"`
	Note          string        `json:"note"`
}

// gateFailOn returns the severity threshold implied by enabled policies:
// if any critical-severity policy is enabled → block on critical; if a high one
// is also enabled → block on high. Defaults to blocking on critical/high.
func (h *Handler) gateFailOn(ctx context.Context) string {
	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		return "high"
	}
	s := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer s.Close(ctx)
	failOn := "critical"
	if rec := readSingle(ctx, s,
		`MATCH (p:SecurityPolicy) WHERE coalesce(p.enabled,true)=true AND p.severity='high' RETURN count(p) AS c`); rec != nil {
		if ovInt(rec, "c") > 0 {
			failOn = "high"
		}
	}
	return failOn
}

// EvaluateGate scans a repo and returns a pass/fail gate verdict.
func (h *Handler) EvaluateGate(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req RepoScanRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	if req.Provider == "" {
		req.Provider = "github"
	}
	if req.Ref == "" {
		req.Ref = "main"
	}
	req.Repo = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(req.Repo), "/"), ".git")

	resp := GateResponse{Repo: req.Repo, Ref: req.Ref, Blocking: []RepoFinding{}, Pass: true}
	resp.FailOn = h.gateFailOn(ctx)

	files, note, err := listRepoFiles(ctx, req)
	if err != nil && req.Provider == "github" && req.Ref == "main" {
		req.Ref = "master"
		resp.Ref = "master"
		files, note, err = listRepoFiles(ctx, req)
	}
	if err != nil {
		resp.Note = err.Error()
		resp.Pass = false // fail closed on scan error
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	resp.Note = note

	scanned := 0
	for _, f := range files {
		kind, ok := scannable(f)
		if !ok {
			continue
		}
		if scanned >= repoMaxFiles {
			break
		}
		content := fetchRepoFile(ctx, req, f)
		if content == "" {
			continue
		}
		scanned++
		for _, fnd := range scanRepoFile(f, kind, content) {
			switch fnd.Severity {
			case "critical":
				resp.Critical++
			case "high":
				resp.High++
			case "medium":
				resp.Medium++
			default:
				resp.Low++
			}
			block := fnd.Severity == "critical" || (resp.FailOn == "high" && fnd.Severity == "high")
			if block {
				resp.Blocking = append(resp.Blocking, fnd)
			}
		}
	}
	resp.FilesScanned = scanned

	// score: 100 minus weighted penalties, floored at 0
	score := 100 - resp.Critical*15 - resp.High*7 - resp.Medium*2
	if score < 0 {
		score = 0
	}
	resp.Score = score
	resp.Pass = len(resp.Blocking) == 0

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
