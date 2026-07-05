package handler

import (
	"fmt"
	"net/http"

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

// SecurityPolicy is one governance policy.
type SecurityPolicy struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
}

var builtinPolicies = []SecurityPolicy{
	{"pol-no-public-s3", "No public S3 buckets", "Storage buckets must not be publicly readable or writable.", "Data Protection", "critical", true, true},
	{"pol-no-open-ingress", "No 0.0.0.0/0 ingress", "Security groups must not allow ingress from the entire internet.", "Network", "high", true, true},
	{"pol-mfa-admins", "MFA required for admins", "All admin identities must have MFA enabled.", "Identity", "high", true, true},
	{"pol-encrypt-at-rest", "Encryption at rest", "Storage and databases must be encrypted at rest.", "Data Protection", "medium", true, true},
	{"pol-no-hardcoded-secrets", "No hardcoded secrets", "Code and IaC must not contain hardcoded credentials.", "AppSec", "critical", true, true},
	{"pol-no-kev-exposed", "No internet-exposed KEV vulns", "Known-exploited CVEs must not exist on internet-facing assets.", "Vulnerability", "critical", true, true},
}

// PolicyUpsertRequest creates or updates a policy.
type PolicyUpsertRequest struct {
	ID          string `json:"id"`
	Name        string `json:"name" validate:"required" required:"true"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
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
			"category": p.Category, "severity": p.Severity,
		})
	}
	if _, err := session.Run(ctx, `
		UNWIND $seeds AS s
		MERGE (p:SecurityPolicy{id: s.id})
		ON CREATE SET p.name=s.name, p.description=s.description, p.category=s.category,
		              p.severity=s.severity, p.enabled=true, p.builtin=true, p.created_at=TIMESTAMP()`,
		map[string]interface{}{"seeds": seeds}); err != nil {
		log.Warn().Err(err).Msg("seed policies")
	}

	policies := []SecurityPolicy{}
	if res, err := session.Run(ctx, `
		MATCH (p:SecurityPolicy)
		RETURN p.id AS id, coalesce(p.name,'') AS name, coalesce(p.description,'') AS description,
		       coalesce(p.category,'') AS category, coalesce(p.severity,'') AS severity,
		       coalesce(p.enabled,true) AS enabled, coalesce(p.builtin,false) AS builtin
		ORDER BY builtin DESC, name`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				p := SecurityPolicy{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"),
					Description: recStr(rec, "description"), Category: recStr(rec, "category"),
					Severity: recStr(rec, "severity"),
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

	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{"policies": policies}); err != nil {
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
		    p.severity=$severity, p.enabled=$enabled, p.updated_at=TIMESTAMP()`,
		map[string]interface{}{
			"id": id, "name": req.Name, "description": req.Description,
			"category": req.Category, "severity": req.Severity, "enabled": req.Enabled,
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
