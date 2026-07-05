package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Effective Access Analysis (CIEM) — computes each identity's *effective* reach
// by traversing assume-role trust chains, not just its direct privilege. Shows
// blast radius: who is effectively account-wide, and which roles an identity can
// reach transitively. POST /deepfence/lookup/effective-access.

// EffectiveAccess is one identity's computed reach.
type EffectiveAccess struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	IsAdmin         bool     `json:"is_admin"`
	Toxic           bool     `json:"toxic"`
	Risk            int64    `json:"risk"`
	DirectAssumable int64    `json:"direct_assumable"`
	ReachCount      int64    `json:"reach_count"`
	AccessLevel     string   `json:"access_level"`
	Reachable       []string `json:"reachable"`
}

// EffectiveAccessResponse is the effective-access view payload.
type EffectiveAccessResponse struct {
	Total     int64             `json:"total"`
	AdminWide int64             `json:"admin_wide"`
	Identities []EffectiveAccess `json:"identities"`
}

func recStrList(rec *neo4j.Record, key string) []string {
	out := []string{}
	if v, ok := rec.Get(key); ok {
		if arr, ok := v.([]interface{}); ok {
			for _, e := range arr {
				if s, ok := e.(string); ok && s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// GetEffectiveAccess returns identities ranked by effective reach / blast radius.
func (h *Handler) GetEffectiveAccess(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := EffectiveAccessResponse{Identities: []EffectiveAccess{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	res, err := session.Run(ctx, `
		MATCH (i:CloudIAMIdentity)
		OPTIONAL MATCH (i)-[:CAN_ASSUME]->(d:CloudIAMIdentity)
		WITH i, count(DISTINCT d) AS direct
		OPTIONAL MATCH (i)-[:CAN_ASSUME*1..5]->(t:CloudIAMIdentity)
		WITH i, direct, [x IN collect(DISTINCT t.name) WHERE x IS NOT NULL] AS reach
		RETURN i.name AS name, coalesce(i.identity_type,'identity') AS type,
		       coalesce(i.is_admin,false) AS admin, coalesce(i.toxic,false) AS toxic,
		       coalesce(i.ciem_risk_score,0) AS risk, direct, reach
		ORDER BY direct DESC, risk DESC LIMIT 200`, nil)
	if err != nil {
		log.Warn().Msgf("effective-access query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	if recs, err := res.Collect(ctx); err == nil {
		for _, rec := range recs {
			ea := EffectiveAccess{
				Name: recStr(rec, "name"), Type: recStr(rec, "type"),
				DirectAssumable: ovInt(rec, "direct"), Risk: ovInt(rec, "risk"),
				Reachable: recStrList(rec, "reach"),
			}
			if v, ok := rec.Get("admin"); ok {
				ea.IsAdmin, _ = v.(bool)
			}
			if v, ok := rec.Get("toxic"); ok {
				ea.Toxic, _ = v.(bool)
			}
			ea.ReachCount = int64(len(ea.Reachable))
			switch {
			case ea.IsAdmin:
				ea.AccessLevel = "Account-wide (admin)"
				resp.AdminWide++
			case ea.ReachCount > 0:
				ea.AccessLevel = "Lateral via assume-role"
			case ea.Toxic:
				ea.AccessLevel = "Toxic privilege"
			default:
				ea.AccessLevel = "Scoped"
			}
			resp.Identities = append(resp.Identities, ea)
		}
	}
	resp.Total = int64(len(resp.Identities))

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
