package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Drift Detection — snapshot the approved cloud inventory as a baseline, then
// detect resources that have appeared or disappeared since (infrastructure
// drift). POST /deepfence/lookup/drift/{baseline,check}.

// DriftCheckResponse reports drift vs the stored baseline.
type DriftCheckResponse struct {
	HasBaseline  bool     `json:"has_baseline"`
	BaselineAt   int64    `json:"baseline_at"`
	BaselineSize int64    `json:"baseline_size"`
	Added        []string `json:"added"`
	Removed      []string `json:"removed"`
	AddedCount   int64    `json:"added_count"`
	RemovedCount int64    `json:"removed_count"`
}

func strList(rec *neo4j.Record, key string) []string {
	out := []string{}
	if v, ok := rec.Get(key); ok {
		if arr, ok := v.([]interface{}); ok {
			for _, e := range arr {
				if s, ok := e.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// SetDriftBaseline snapshots the current cloud inventory as the approved baseline.
func (h *Handler) SetDriftBaseline(w http.ResponseWriter, r *http.Request) {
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

	var count int64
	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource) WITH collect(r.node_id) AS ids
		MERGE (b:DriftBaseline{id:'default'})
		SET b.resources = ids, b.created_at = TIMESTAMP(), b.count = size(ids)
		RETURN size(ids) AS c`, nil); err == nil {
		if rec, err := res.Single(ctx); err == nil {
			count = ovInt(rec, "c")
		}
	} else {
		log.Error().Msgf("set drift baseline: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "baseline_size": count})
}

// CheckDrift compares the current inventory against the baseline.
func (h *Handler) CheckDrift(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := DriftCheckResponse{Added: []string{}, Removed: []string{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	res, err := session.Run(ctx, `
		OPTIONAL MATCH (b:DriftBaseline{id:'default'})
		WITH b, coalesce(b.resources, []) AS base
		MATCH (r:CloudResource) WITH b, base, collect(r.node_id) AS current
		RETURN b IS NOT NULL AS has_baseline, coalesce(b.created_at,0) AS at,
		       size(base) AS base_size,
		       [x IN current WHERE NOT x IN base] AS added,
		       [x IN base WHERE NOT x IN current] AS removed`, nil)
	if err != nil {
		log.Error().Msgf("check drift: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if rec, err := res.Single(ctx); err == nil {
		if v, ok := rec.Get("has_baseline"); ok {
			resp.HasBaseline, _ = v.(bool)
		}
		resp.BaselineAt = ovInt(rec, "at")
		resp.BaselineSize = ovInt(rec, "base_size")
		resp.Added = strList(rec, "added")
		resp.Removed = strList(rec, "removed")
		resp.AddedCount = int64(len(resp.Added))
		resp.RemovedCount = int64(len(resp.Removed))
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
