package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// CloudIAMIdentityRow is one CIEM identity for the dashboard view.
type CloudIAMIdentityRow struct {
	ARN              string `json:"arn"`
	Name             string `json:"name"`
	IdentityType     string `json:"identity_type"`
	AccountID        string `json:"account_id"`
	IsAdmin          bool   `json:"is_admin"`
	HasWildcard      bool   `json:"has_wildcard"`
	MFAEnabled       bool   `json:"mfa_enabled"`
	DirectlyAttached bool   `json:"directly_attached"`
	CIEMRiskScore    int64  `json:"ciem_risk_score"`
	Toxic            bool   `json:"toxic"`
}

// CIEMResponse is the cloud-iam-identities lookup payload.
type CIEMResponse struct {
	Total      int                   `json:"total"`
	Toxic      int                   `json:"toxic"`
	Admin      int                   `json:"admin"`
	Identities []CloudIAMIdentityRow `json:"identities"`
}

func ciemStr(rec *neo4j.Record, k string) string {
	if v, ok := rec.Get(k); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func ciemBool(rec *neo4j.Record, k string) bool {
	if v, ok := rec.Get(k); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func ciemInt(rec *neo4j.Record, k string) int64 {
	if v, ok := rec.Get(k); ok {
		if i, ok := v.(int64); ok {
			return i
		}
	}
	return 0
}

// GetCloudIAMIdentities returns CIEM identities ranked by risk for the dashboard.
func (h *Handler) GetCloudIAMIdentities(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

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
		RETURN i.arn AS arn, i.name AS name, i.identity_type AS identity_type,
		       i.account_id AS account_id,
		       coalesce(i.is_admin,false) AS is_admin,
		       coalesce(i.has_wildcard,false) AS has_wildcard,
		       coalesce(i.mfa_enabled,false) AS mfa_enabled,
		       coalesce(i.directly_attached,false) AS directly_attached,
		       coalesce(i.ciem_risk_score,0) AS ciem_risk_score,
		       coalesce(i.toxic,false) AS toxic
		ORDER BY ciem_risk_score DESC`, nil)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	resp := CIEMResponse{Identities: []CloudIAMIdentityRow{}}
	for _, rec := range recs {
		row := CloudIAMIdentityRow{
			ARN:              ciemStr(rec, "arn"),
			Name:             ciemStr(rec, "name"),
			IdentityType:     ciemStr(rec, "identity_type"),
			AccountID:        ciemStr(rec, "account_id"),
			IsAdmin:          ciemBool(rec, "is_admin"),
			HasWildcard:      ciemBool(rec, "has_wildcard"),
			MFAEnabled:       ciemBool(rec, "mfa_enabled"),
			DirectlyAttached: ciemBool(rec, "directly_attached"),
			CIEMRiskScore:    ciemInt(rec, "ciem_risk_score"),
			Toxic:            ciemBool(rec, "toxic"),
		}
		resp.Identities = append(resp.Identities, row)
		resp.Total++
		if row.Toxic {
			resp.Toxic++
		}
		if row.IsAdmin {
			resp.Admin++
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
