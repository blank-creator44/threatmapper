package handler

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Code-to-Cloud Correlation — links deployed cloud resources back to the IaC
// that defines them. Parses `resource "type" "name"` declarations from a repo's
// Terraform and correlates them to the live cloud inventory by resource type
// (exact when a name matches), so a cloud finding points to the file that
// defines it. POST /deepfence/lookup/code-to-cloud.

var tfResourceRe = regexp.MustCompile(`(?m)resource\s+"([a-z0-9_]+)"\s+"([a-zA-Z0-9_-]+)"`)

// C2CLink is one IaC↔cloud correlation.
type C2CLink struct {
	IaCType    string `json:"iac_type"`
	IaCName    string `json:"iac_name"`
	IaCFile    string `json:"iac_file"`
	CloudType  string `json:"cloud_type"`  // matched cloud node_type (may be "")
	CloudCount int64  `json:"cloud_count"` // deployed instances of that type
	ExactMatch bool   `json:"exact_match"` // an instance name matched the IaC name
	Deployed   bool   `json:"deployed"`
}

// CodeToCloudResponse is the correlation payload.
type CodeToCloudResponse struct {
	Repo         string    `json:"repo"`
	IaCResources int       `json:"iac_resources"`
	Linked       int       `json:"linked"`
	Links        []C2CLink `json:"links"`
	Note         string    `json:"note"`
}

// tfTypeToCloudType maps a Terraform resource type to the cloud inventory
// node_type it deploys to (best-effort; falls back to substring match).
func cloudTypeMatches(tfType, cloudType string) bool {
	// e.g. tf "aws_s3_bucket" vs cloud node_type "aws_s3_bucket"
	if strings.EqualFold(tfType, cloudType) {
		return true
	}
	// tolerate provider prefix / naming drift by comparing the significant tail
	tt := strings.TrimPrefix(strings.ToLower(tfType), "aws_")
	ct := strings.TrimPrefix(strings.ToLower(cloudType), "aws_")
	return tt != "" && (strings.Contains(ct, tt) || strings.Contains(tt, ct))
}

// CorrelateCodeToCloud fetches a repo, extracts IaC resources, and correlates
// them to the live cloud inventory.
func (h *Handler) CorrelateCodeToCloud(w http.ResponseWriter, r *http.Request) {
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

	resp := CodeToCloudResponse{Repo: req.Repo, Links: []C2CLink{}}

	files, note, err := listRepoFiles(ctx, req)
	if err != nil && req.Provider == "github" && req.Ref == "main" {
		req.Ref = "master"
		files, note, err = listRepoFiles(ctx, req)
	}
	if err != nil {
		resp.Note = err.Error()
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	resp.Note = note

	// parse IaC resource declarations from .tf files
	type iacRes struct{ typ, name, file string }
	decls := []iacRes{}
	scanned := 0
	for _, f := range files {
		if !strings.HasSuffix(strings.ToLower(f), ".tf") {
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
		for _, m := range tfResourceRe.FindAllStringSubmatch(content, -1) {
			decls = append(decls, iacRes{typ: m[1], name: m[2], file: f})
		}
	}
	resp.IaCResources = len(decls)
	if len(decls) == 0 {
		if resp.Note == "" {
			resp.Note = "no Terraform resource declarations found in repo"
		}
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}

	// load cloud inventory grouped by type + names
	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	type cloudGroup struct {
		count int64
		names map[string]bool
	}
	inv := map[string]*cloudGroup{}
	if res, err := session.Run(ctx, `MATCH (r:CloudResource)
		RETURN coalesce(r.node_type,'') AS type, coalesce(r.node_name, r.node_id,'') AS name`, nil); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, rec := range recs {
				t := strings.ToLower(recStr(rec, "type"))
				if t == "" {
					continue
				}
				g := inv[t]
				if g == nil {
					g = &cloudGroup{names: map[string]bool{}}
					inv[t] = g
				}
				g.count++
				g.names[strings.ToLower(recStr(rec, "name"))] = true
			}
		}
	}

	// dedup declarations (type+name) and correlate
	seen := map[string]bool{}
	for _, d := range decls {
		key := d.typ + "|" + d.name
		if seen[key] {
			continue
		}
		seen[key] = true
		link := C2CLink{IaCType: d.typ, IaCName: d.name, IaCFile: d.file}
		for ct, g := range inv {
			if cloudTypeMatches(d.typ, ct) {
				link.CloudType = ct
				link.CloudCount = g.count
				link.Deployed = true
				if g.names[strings.ToLower(d.name)] {
					link.ExactMatch = true
				}
				break
			}
		}
		if link.Deployed {
			resp.Linked++
		}
		resp.Links = append(resp.Links, link)
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
