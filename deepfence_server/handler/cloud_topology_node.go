package handler

import (
	"encoding/json"
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Node-detail for the Data-Flow drawer: everything the graph actually links to a
// single CloudResource. Per the graph model only COMPLIANCE ((:CloudCompliance)-
// [:SCANNED]->(:CloudResource)) and MALWARE IOC ((:CloudResource)-[:MATCHES_IOC]->
// (:MalwareIOC)) are real relationships. Vulnerabilities / secrets / IAM identities
// have NO link to a CloudResource in this schema, so they are returned empty (the UI
// hides empty sections rather than inventing a join).
// POST /deepfence/lookup/cloud-topology/node  body: {"node_id":"..."}.

// TopoNodeDetailResponse is the per-resource findings payload.
type TopoNodeDetailResponse struct {
	Compliance      []map[string]string `json:"compliance"`
	IOC             []map[string]string `json:"ioc"`
	Secrets         []map[string]string `json:"secrets"`
	Vulnerabilities []map[string]string `json:"vulnerabilities"`
	Identities      []map[string]string `json:"identities"`
}

// GetCloudTopologyNode returns findings linked to one CloudResource by node_id.
func (h *Handler) GetCloudTopologyNode(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var body struct {
		NodeID string `json:"node_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	resp := TopoNodeDetailResponse{
		Compliance: []map[string]string{}, IOC: []map[string]string{},
		Secrets: []map[string]string{}, Vulnerabilities: []map[string]string{},
		Identities: []map[string]string{},
	}
	if body.NodeID == "" {
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	params := map[string]interface{}{"id": body.NodeID}

	// malware IOC (real :MATCHES_IOC edge)
	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource {node_id:$id})-[:MATCHES_IOC]->(m:MalwareIOC)
		RETURN coalesce(m.malware, m.value, 'malware match') AS name,
		       coalesce(m.severity, m.type, toString(m.confidence), '') AS sev`, params); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.IOC = append(resp.IOC, map[string]string{
					"name": recStr(rec, "name"), "severity": recStr(rec, "sev"),
				})
			}
		}
	}

	// compliance (real :SCANNED edge, with property-join fallback)
	if res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance)-[:SCANNED]->(r:CloudResource {node_id:$id})
		RETURN coalesce(c.control_id, c.title, 'control') AS control,
		       coalesce(c.title,'') AS title, coalesce(c.status,'') AS status,
		       coalesce(c.service,'') AS service
		ORDER BY status DESC LIMIT 200`, params); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.Compliance = append(resp.Compliance, map[string]string{
					"control": recStr(rec, "control"), "title": recStr(rec, "title"),
					"status": recStr(rec, "status"), "service": recStr(rec, "service"),
				})
			}
		}
	}
	if len(resp.Compliance) == 0 {
		if res, err := session.Run(ctx, `
			MATCH (r:CloudResource {node_id:$id})
			MATCH (c:CloudCompliance {resource: r.node_id})
			RETURN coalesce(c.control_id, c.title, 'control') AS control,
			       coalesce(c.title,'') AS title, coalesce(c.status,'') AS status,
			       coalesce(c.service,'') AS service
			ORDER BY status DESC LIMIT 200`, params); err == nil {
			if recs, err := res.Collect(ctx); err == nil {
				for _, rec := range recs {
					resp.Compliance = append(resp.Compliance, map[string]string{
						"control": recStr(rec, "control"), "title": recStr(rec, "title"),
						"status": recStr(rec, "status"), "service": recStr(rec, "service"),
					})
				}
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
