package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Incident Investigation — drill into a single entity and pull together all
// the context an analyst needs: what it is, why it's risky, and everything
// related (exposure, IOC hits, vulnerabilities, remediation).
// POST /deepfence/lookup/investigation.

// InvestigationItem is one piece of investigation context.
type InvestigationItem struct {
	Category string `json:"category"`
	Label    string `json:"label"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

// InvestigationRequest names the entity to investigate.
type InvestigationRequest struct {
	Entity string `json:"entity" validate:"required,min=2" required:"true"`
}

// InvestigationResponse is the investigation panel payload.
type InvestigationResponse struct {
	Found      bool                `json:"found"`
	Name       string              `json:"name"`
	Kind       string              `json:"kind"`
	Detail     string              `json:"detail"`
	Context    []InvestigationItem `json:"context"`
	NextSteps  []string            `json:"next_steps"`
}

// GetInvestigation builds a context panel for one entity.
func (h *Handler) GetInvestigation(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req InvestigationRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	q := strings.ToLower(strings.TrimSpace(req.Entity))
	resp := InvestigationResponse{Context: []InvestigationItem{}, NextSteps: []string{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// resolve the entity — cloud resource first (richest context).
	rec, _ := session.Run(ctx, `
		MATCH (r:CloudResource)
		WHERE toLower(coalesce(r.node_name,'')) CONTAINS $q
		   OR toLower(coalesce(r.node_id,'')) = $q
		   OR toLower(coalesce(r.resource_id,'')) CONTAINS $q
		RETURN r.node_id AS id, coalesce(r.node_name,r.node_id,'') AS name,
		       coalesce(r.node_type,'') AS type, coalesce(r.account_id,'') AS account,
		       coalesce(r.cloud_region,r.region,'') AS region,
		       coalesce(r.bucket_policy_is_public,false) AS pubbucket,
		       coalesce(r.public_ip_address,'') AS pubip,
		       coalesce(r.malware_ioc_match,false) AS ioc
		LIMIT 1`, map[string]interface{}{"q": q})
	row, err := rec.Single(ctx)
	if err == nil && row != nil {
		resp.Found = true
		resp.Name = recStr(row, "name")
		resp.Kind = "Cloud Resource"
		resp.Detail = recStr(row, "type") + " · " + recStr(row, "account") + " · " + recStr(row, "region")

		if v, ok := row.Get("pubbucket"); ok {
			if b, _ := v.(bool); b {
				resp.Context = append(resp.Context, InvestigationItem{
					"Exposure", "Public access policy", "Resource is publicly reachable from the internet.", "high"})
				resp.NextSteps = append(resp.NextSteps, "Remove public access; restrict to authorized principals.")
			}
		}
		if ip := recStr(row, "pubip"); ip != "" {
			resp.Context = append(resp.Context, InvestigationItem{
				"Exposure", "Public IP", ip, "high"})
		}
		if v, ok := row.Get("ioc"); ok {
			if b, _ := v.(bool); b {
				resp.Context = append(resp.Context, InvestigationItem{
					"Threat", "Malware IOC match", "Asset matches a known malware indicator.", "critical"})
				resp.NextSteps = append(resp.NextSteps, "Isolate the asset and investigate for compromise.")
			}
		}

		// related malware IOCs
		id := recStr(row, "id")
		if res, err := session.Run(ctx,
			`MATCH (r:CloudResource{node_id:$id})-[:MATCHES_IOC]->(m:MalwareIOC)
			 RETURN m.value AS value, coalesce(m.malware,'') AS malware LIMIT 20`,
			map[string]interface{}{"id": id}); err == nil {
			if recs, _ := res.Collect(ctx); recs != nil {
				for _, m := range recs {
					resp.Context = append(resp.Context, InvestigationItem{
						"Threat", "IOC: " + recStr(m, "value"), recStr(m, "malware"), "critical"})
				}
			}
		}
	}

	// remediation tasks referencing the entity (works regardless of entity kind)
	if res, err := session.Run(ctx,
		`MATCH (t:RemediationTask) WHERE toLower(coalesce(t.id,'')) CONTAINS $q OR toLower(coalesce(t.title,'')) CONTAINS $q
		 RETURN coalesce(t.title,t.id,'') AS title, coalesce(t.status,'') AS status LIMIT 20`,
		map[string]interface{}{"q": q}); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, t := range recs {
				resp.Found = true
				if resp.Name == "" {
					resp.Name = req.Entity
					resp.Kind = "Finding"
				}
				resp.Context = append(resp.Context, InvestigationItem{
					"Remediation", recStr(t, "title"), "status: " + recStr(t, "status"), "medium"})
			}
		}
	}

	if !resp.Found {
		resp.Name = req.Entity
	}
	if len(resp.NextSteps) == 0 && resp.Found {
		resp.NextSteps = append(resp.NextSteps, "Promote to the Remediation board to track a fix.")
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
