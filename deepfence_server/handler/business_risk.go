package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Business Risk Quantification — tag assets with business value / crown-jewel /
// data sensitivity, then convert technical exposure into board-ready financial
// risk ($ at risk). USP: speaks money, not CVEs.
// POST /deepfence/lookup/business-context/upsert  (tag an asset)
// POST /deepfence/lookup/business-risk            (quantified view)

// BusinessContextRequest tags one asset with business context.
type BusinessContextRequest struct {
	AssetID         string `json:"asset_id" validate:"required" required:"true"`
	AssetName       string `json:"asset_name"`
	CrownJewel      bool   `json:"crown_jewel"`
	DataSensitivity string `json:"data_sensitivity"`
	BusinessValue   int64  `json:"business_value"`
}

// BusinessRiskItem is one tagged asset with its quantified risk.
type BusinessRiskItem struct {
	AssetID         string  `json:"asset_id"`
	Name            string  `json:"name"`
	CrownJewel      bool    `json:"crown_jewel"`
	DataSensitivity string  `json:"data_sensitivity"`
	BusinessValue   int64   `json:"business_value"`
	RiskFactor      float64 `json:"risk_factor"`
	AtRisk          int64   `json:"at_risk"`
	Reason          string  `json:"reason"`
}

// AssetOption is a taggable asset for the picker.
type AssetOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// BusinessRiskResponse is the quantified business-risk payload.
type BusinessRiskResponse struct {
	TotalAtRisk     int64              `json:"total_at_risk"`
	TotalValue      int64              `json:"total_value"`
	CrownJewels     int64              `json:"crown_jewels"`
	Items           []BusinessRiskItem `json:"items"`
	AvailableAssets []AssetOption      `json:"available_assets"`
}

// UpsertBusinessContext tags an asset with business context.
func (h *Handler) UpsertBusinessContext(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req BusinessContextRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	session, closeFn, err := h.writeSession(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer closeFn()
	if _, err := session.Run(ctx, `
		MERGE (b:BusinessContext{asset_id: $id})
		SET b.asset_name = $name, b.crown_jewel = $crown, b.data_sensitivity = $sens,
		    b.business_value = $value, b.updated_at = TIMESTAMP()`,
		map[string]interface{}{
			"id": req.AssetID, "name": req.AssetName, "crown": req.CrownJewel,
			"sens": req.DataSensitivity, "value": req.BusinessValue,
		}); err != nil {
		log.Error().Msgf("upsert business context: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// riskFactorFor derives an exposure likelihood (0..1) + reason from signals.
func riskFactorFor(exposed, ioc bool) (float64, string) {
	switch {
	case ioc:
		return 0.9, "active malware IOC on asset"
	case exposed:
		return 0.6, "publicly exposed"
	default:
		return 0.15, "internal, no active exposure"
	}
}

// GetBusinessRisk returns quantified financial risk across tagged assets.
func (h *Handler) GetBusinessRisk(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := BusinessRiskResponse{Items: []BusinessRiskItem{}, AvailableAssets: []AssetOption{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if res, err := session.Run(ctx, `
		MATCH (b:BusinessContext)
		OPTIONAL MATCH (r:CloudResource{node_id: b.asset_id})
		RETURN b.asset_id AS id, coalesce(b.asset_name, b.asset_id, '') AS name,
		       coalesce(b.crown_jewel,false) AS crown, coalesce(b.data_sensitivity,'') AS sens,
		       coalesce(b.business_value,0) AS value,
		       (coalesce(r.public_ip_address,'')<>'' OR coalesce(r.bucket_policy_is_public,false)) AS exposed,
		       coalesce(r.malware_ioc_match,false) AS ioc`, nil); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, rec := range recs {
				it := BusinessRiskItem{
					AssetID: recStr(rec, "id"), Name: recStr(rec, "name"),
					DataSensitivity: recStr(rec, "sens"), BusinessValue: ovInt(rec, "value"),
				}
				if v, ok := rec.Get("crown"); ok {
					it.CrownJewel, _ = v.(bool)
				}
				exposed, ioc := false, false
				if v, ok := rec.Get("exposed"); ok {
					exposed, _ = v.(bool)
				}
				if v, ok := rec.Get("ioc"); ok {
					ioc, _ = v.(bool)
				}
				it.RiskFactor, it.Reason = riskFactorFor(exposed, ioc)
				it.AtRisk = int64(float64(it.BusinessValue) * it.RiskFactor)
				resp.TotalAtRisk += it.AtRisk
				resp.TotalValue += it.BusinessValue
				if it.CrownJewel {
					resp.CrownJewels++
				}
				resp.Items = append(resp.Items, it)
			}
		}
	}

	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		RETURN r.node_id AS id, coalesce(r.node_name, r.resource_id, r.node_id,'') AS name,
		       coalesce(r.node_type,'') AS type ORDER BY name LIMIT 300`, nil); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, rec := range recs {
				resp.AvailableAssets = append(resp.AvailableAssets, AssetOption{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"), Type: recStr(rec, "type"),
				})
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
