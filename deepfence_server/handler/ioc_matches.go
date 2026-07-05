package handler

import (
	"context"
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// IOCMatch is one asset that matched a malware indicator of compromise.
type IOCMatch struct {
	AssetID    string `json:"asset_id"`
	AssetName  string `json:"asset_name"`
	AssetType  string `json:"asset_type"`
	IOCValue   string `json:"ioc_value"`
	IOCType    string `json:"ioc_type"`
	Malware    string `json:"malware"`
	Confidence int64  `json:"confidence"`
}

// IOCMatchesResponse is the malware-IOC correlation page payload.
type IOCMatchesResponse struct {
	Configured  bool       `json:"configured"`
	MatchCount  int64      `json:"match_count"`
	AssetCount  int64      `json:"asset_count"`
	Matches     []IOCMatch `json:"matches"`
}

// GetMalwareIOCMatches returns assets that matched a malware-intel IOC, as
// materialised by the CorrelateMalwareIOCs cron (see docs/adr/0003).
func (h *Handler) GetMalwareIOCMatches(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := IOCMatchesResponse{Matches: []IOCMatch{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// The page is "configured" once the malware-IOC node label exists at all,
	// i.e. correlation has run at least once.
	if rec := readSingle(ctx, session, `MATCH (m:MalwareIOC) RETURN count(m) AS c`); rec != nil {
		if c, ok := rec.Get("c"); ok {
			if n, ok := c.(int64); ok && n >= 0 {
				resp.Configured = true
			}
		}
	}

	res, err := session.Run(ctx, `
		MATCH (a)-[:MATCHES_IOC]->(m:MalwareIOC)
		RETURN coalesce(a.node_id, a.arn, '') AS asset_id,
		       coalesce(a.node_name, a.name, a.public_ip_address, a.node_id, '') AS asset_name,
		       labels(a)[0] AS asset_type,
		       m.value AS ioc_value, coalesce(m.type,'') AS ioc_type,
		       coalesce(m.malware,'') AS malware, coalesce(m.confidence,0) AS confidence
		ORDER BY confidence DESC LIMIT 500`, nil)
	if err != nil {
		log.Warn().Msgf("ioc-matches query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	recs, err := res.Collect(ctx)
	if err == nil {
		assets := map[string]struct{}{}
		for _, rec := range recs {
			m := IOCMatch{Confidence: ovInt(rec, "confidence")}
			m.AssetID = recStr(rec, "asset_id")
			m.AssetName = recStr(rec, "asset_name")
			m.AssetType = recStr(rec, "asset_type")
			m.IOCValue = recStr(rec, "ioc_value")
			m.IOCType = recStr(rec, "ioc_type")
			m.Malware = recStr(rec, "malware")
			resp.Matches = append(resp.Matches, m)
			assets[m.AssetID] = struct{}{}
		}
		resp.MatchCount = int64(len(resp.Matches))
		resp.AssetCount = int64(len(assets))
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// readSingle runs a query and returns its single record, or nil.
func readSingle(ctx context.Context, session neo4j.SessionWithContext, query string) *neo4j.Record {
	res, err := session.Run(ctx, query, nil)
	if err != nil {
		return nil
	}
	rec, err := res.Single(ctx)
	if err != nil {
		return nil
	}
	return rec
}

// recStr pulls a string field from a record, defaulting to "".
func recStr(rec *neo4j.Record, k string) string {
	if v, ok := rec.Get(k); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
