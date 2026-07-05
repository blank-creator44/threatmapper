package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Threat Hunting — a free-text hunt across the security graph: assets,
// identities, malware IOCs, vulnerabilities and remediation tasks. One query
// surfaces every place an indicator (IP, domain, CVE, name, malware family)
// shows up across the estate. POST /deepfence/lookup/threat-hunt.

// HuntResult is one matched entity.
type HuntResult struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Badge  string `json:"badge"`
}

// ThreatHuntRequest carries the hunt query.
type ThreatHuntRequest struct {
	Query string `json:"query" validate:"required,min=2" required:"true"`
}

// ThreatHuntResponse is the hunt result set.
type ThreatHuntResponse struct {
	Query   string       `json:"query"`
	Total   int          `json:"total"`
	Results []HuntResult `json:"results"`
}

// ThreatHunt searches the graph for a free-text indicator across entity types.
func (h *Handler) ThreatHunt(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req ThreatHuntRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	q := strings.ToLower(strings.TrimSpace(req.Query))
	resp := ThreatHuntResponse{Query: req.Query, Results: []HuntResult{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	run := func(query string, fn func(rec *neo4j.Record)) {
		res, err := session.Run(ctx, query, map[string]interface{}{"q": q})
		if err != nil {
			log.Warn().Msgf("hunt query: %v", err)
			return
		}
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				fn(rec)
			}
		}
	}

	// cloud resources / assets
	run(`MATCH (r:CloudResource)
		WHERE toLower(coalesce(r.node_name,'')) CONTAINS $q
		   OR toLower(coalesce(r.node_type,'')) CONTAINS $q
		   OR toLower(coalesce(r.resource_id,'')) CONTAINS $q
		   OR toLower(coalesce(r.public_ip_address,'')) CONTAINS $q
		   OR toLower(coalesce(r.account_id,'')) CONTAINS $q
		RETURN coalesce(r.node_name, r.resource_id, r.node_id,'') AS name,
		       coalesce(r.node_type,'') AS type, coalesce(r.account_id,'') AS account,
		       coalesce(r.bucket_policy_is_public,false) AS pub LIMIT 40`,
		func(rec *neo4j.Record) {
			badge := ""
			if v, ok := rec.Get("pub"); ok {
				if b, _ := v.(bool); b {
					badge = "PUBLIC"
				}
			}
			resp.Results = append(resp.Results, HuntResult{
				Kind: "Cloud Resource", Name: recStr(rec, "name"),
				Detail: recStr(rec, "type") + " · " + recStr(rec, "account"), Badge: badge,
			})
		})

	// identities
	run(`MATCH (i:CloudIAMIdentity)
		WHERE toLower(coalesce(i.name,'')) CONTAINS $q OR toLower(coalesce(i.identity_type,'')) CONTAINS $q
		RETURN coalesce(i.name,'') AS name, coalesce(i.identity_type,'identity') AS type,
		       coalesce(i.is_admin,false) AS admin, coalesce(i.ciem_risk_score,0) AS risk LIMIT 40`,
		func(rec *neo4j.Record) {
			badge := ""
			if v, ok := rec.Get("admin"); ok {
				if b, _ := v.(bool); b {
					badge = "ADMIN"
				}
			}
			resp.Results = append(resp.Results, HuntResult{
				Kind: "Identity", Name: recStr(rec, "name"),
				Detail: recStr(rec, "type"), Badge: badge,
			})
		})

	// malware IOCs
	run(`MATCH (m:MalwareIOC)
		WHERE toLower(coalesce(m.value,'')) CONTAINS $q OR toLower(coalesce(m.malware,'')) CONTAINS $q
		   OR toLower(coalesce(m.type,'')) CONTAINS $q
		RETURN coalesce(m.value,'') AS value, coalesce(m.malware,'') AS malware,
		       coalesce(m.type,'') AS type LIMIT 40`,
		func(rec *neo4j.Record) {
			resp.Results = append(resp.Results, HuntResult{
				Kind: "Malware IOC", Name: recStr(rec, "value"),
				Detail: recStr(rec, "malware") + " · " + recStr(rec, "type"), Badge: "IOC",
			})
		})

	// vulnerabilities
	run(`MATCH (v:Vulnerability)
		WHERE toLower(coalesce(v.cve_id,'')) CONTAINS $q
		   OR toLower(coalesce(v.cve_caused_by_package,'')) CONTAINS $q
		RETURN coalesce(v.cve_id,'') AS cve, coalesce(v.cve_severity,'') AS sev,
		       coalesce(v.df_risk_score,0) AS risk LIMIT 40`,
		func(rec *neo4j.Record) {
			resp.Results = append(resp.Results, HuntResult{
				Kind: "Vulnerability", Name: recStr(rec, "cve"),
				Detail: recStr(rec, "sev"), Badge: "",
			})
		})

	// remediation tasks
	run(`MATCH (t:RemediationTask)
		WHERE toLower(coalesce(t.title,'')) CONTAINS $q OR toLower(coalesce(t.id,'')) CONTAINS $q
		RETURN coalesce(t.title, t.id,'') AS title, coalesce(t.status,'') AS status LIMIT 20`,
		func(rec *neo4j.Record) {
			resp.Results = append(resp.Results, HuntResult{
				Kind: "Remediation", Name: recStr(rec, "title"),
				Detail: recStr(rec, "status"), Badge: "",
			})
		})

	resp.Total = len(resp.Results)
	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
