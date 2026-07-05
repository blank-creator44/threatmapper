package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// Repository Scanning — the GitHub/GitLab connector. Fetches a repo's files
// via the provider API and runs them through the existing IaC + SAST engines.
// Public repos work token-free; a token is used for private repos / higher
// rate limits. This is the foundation for PR scanning & CI security.
// POST /deepfence/lookup/repo-scan.

const repoMaxFiles = 60

// RepoScanRequest identifies a repo to scan.
type RepoScanRequest struct {
	Provider string `json:"provider"` // github | gitlab
	Repo     string `json:"repo" validate:"required" required:"true"`
	Ref      string `json:"ref"`
	Token    string `json:"token"`
}

// RepoFinding is one finding located in a repo file.
type RepoFinding struct {
	File     string `json:"file"`
	RuleID   string `json:"rule_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
}

// RepoScanResponse is the repo scan result.
type RepoScanResponse struct {
	Repo         string        `json:"repo"`
	Ref          string        `json:"ref"`
	FilesScanned int           `json:"files_scanned"`
	Critical     int           `json:"critical"`
	High         int           `json:"high"`
	Medium       int           `json:"medium"`
	Low          int           `json:"low"`
	Findings     []RepoFinding `json:"findings"`
	Note         string        `json:"note"`
}

func scannable(path string) (kind string, ok bool) {
	l := strings.ToLower(path)
	base := l
	if i := strings.LastIndex(l, "/"); i >= 0 {
		base = l[i+1:]
	}
	switch {
	case strings.HasSuffix(l, ".tf"):
		return "iac:terraform", true
	case base == "dockerfile" || strings.HasSuffix(l, ".dockerfile"):
		return "iac:dockerfile", true
	case strings.HasSuffix(l, ".yaml") || strings.HasSuffix(l, ".yml"):
		return "iac:kubernetes", true
	case strings.HasSuffix(l, ".py"), strings.HasSuffix(l, ".js"), strings.HasSuffix(l, ".ts"),
		strings.HasSuffix(l, ".go"), strings.HasSuffix(l, ".rb"), strings.HasSuffix(l, ".java"),
		strings.HasSuffix(l, ".php"), strings.HasSuffix(l, ".sh"):
		return "code", true
	}
	return "", false
}

// scanRepoFile applies the right engine to one file's content.
func scanRepoFile(path, kind, content string) []RepoFinding {
	out := []RepoFinding{}
	if strings.HasPrefix(kind, "iac:") {
		t := strings.TrimPrefix(kind, "iac:")
		for _, rule := range iacRules {
			if !ruleApplies(rule, t) {
				continue
			}
			for _, loc := range rule.re.FindAllStringIndex(content, 20) {
				line, _ := lineAt(content, loc[0])
				out = append(out, RepoFinding{path, rule.ID, rule.Title, rule.Severity, line})
			}
		}
	} else {
		for _, rule := range codeRules {
			for _, loc := range rule.re.FindAllStringIndex(content, 20) {
				line, _ := lineAt(content, loc[0])
				out = append(out, RepoFinding{path, rule.ID, rule.Title, rule.Severity, line})
			}
		}
	}
	return out
}

func httpGet(ctx context.Context, u string, headers map[string]string) ([]byte, int, error) {
	client := &http.Client{Timeout: 25 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Kyro9-Scanner")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b, resp.StatusCode, nil
}

// listRepoFiles returns scannable file paths for the repo (provider-specific).
func listRepoFiles(ctx context.Context, req RepoScanRequest) ([]string, string, error) {
	files := []string{}
	if req.Provider == "gitlab" {
		enc := url.PathEscape(req.Repo)
		u := fmt.Sprintf("https://gitlab.com/api/v4/projects/%s/repository/tree?recursive=true&ref=%s&per_page=100", enc, req.Ref)
		h := map[string]string{}
		if req.Token != "" {
			h["PRIVATE-TOKEN"] = req.Token
		}
		b, code, err := httpGet(ctx, u, h)
		if err != nil {
			return nil, "", err
		}
		if code != 200 {
			return nil, "", fmt.Errorf("gitlab tree: HTTP %d", code)
		}
		var tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		}
		_ = json.Unmarshal(b, &tree)
		for _, e := range tree {
			if e.Type == "blob" {
				files = append(files, e.Path)
			}
		}
		return files, "", nil
	}
	// github
	h := map[string]string{"Accept": "application/vnd.github+json"}
	if req.Token != "" {
		h["Authorization"] = "Bearer " + req.Token
	}
	u := fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s?recursive=1", req.Repo, req.Ref)
	b, code, err := httpGet(ctx, u, h)
	if err != nil {
		return nil, "", err
	}
	if code == 403 {
		return nil, "", fmt.Errorf("github: rate-limited or forbidden (add a token for higher limits)")
	}
	if code != 200 {
		return nil, "", fmt.Errorf("github tree: HTTP %d (check repo/ref)", code)
	}
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	_ = json.Unmarshal(b, &tree)
	note := ""
	if tree.Truncated {
		note = "large repo — file list truncated by provider"
	}
	for _, e := range tree.Tree {
		if e.Type == "blob" {
			files = append(files, e.Path)
		}
	}
	return files, note, nil
}

// fetchRepoFile returns raw file content.
func fetchRepoFile(ctx context.Context, req RepoScanRequest, path string) string {
	var u string
	h := map[string]string{}
	if req.Provider == "gitlab" {
		enc := url.PathEscape(req.Repo)
		u = fmt.Sprintf("https://gitlab.com/api/v4/projects/%s/repository/files/%s/raw?ref=%s",
			enc, url.PathEscape(path), req.Ref)
		if req.Token != "" {
			h["PRIVATE-TOKEN"] = req.Token
		}
	} else {
		u = fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", req.Repo, req.Ref, path)
		if req.Token != "" {
			h["Authorization"] = "Bearer " + req.Token
		}
	}
	b, code, err := httpGet(ctx, u, h)
	if err != nil || code != 200 {
		return ""
	}
	return string(b)
}

// ScanRepo fetches a repo and runs IaC + SAST engines over its files.
func (h *Handler) ScanRepo(w http.ResponseWriter, r *http.Request) {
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

	resp := RepoScanResponse{Repo: req.Repo, Ref: req.Ref, Findings: []RepoFinding{}}

	files, note, err := listRepoFiles(ctx, req)
	if err != nil && req.Provider == "github" && req.Ref == "main" {
		// many repos still default to master
		req.Ref = "master"
		resp.Ref = "master"
		files, note, err = listRepoFiles(ctx, req)
	}
	if err != nil {
		resp.Note = err.Error()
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
			resp.Note = fmt.Sprintf("scanned first %d files (repo has more)", repoMaxFiles)
			break
		}
		content := fetchRepoFile(ctx, req, f)
		if content == "" {
			continue
		}
		scanned++
		for _, fnd := range scanRepoFile(f, kind, content) {
			resp.Findings = append(resp.Findings, fnd)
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
		}
	}
	resp.FilesScanned = scanned

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
