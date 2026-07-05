package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ASPM (Application Security Posture Management) — rolls posture findings up by
// application/service component, giving a per-service grade and risk view (the
// closest application-level grouping available from cloud posture data).
// POST /deepfence/lookup/aspm.

// ASPMApp is one application/service component's posture.
type ASPMApp struct {
	Name              string  `json:"name"`
	Failing           int64   `json:"failing"`
	Passing           int64   `json:"passing"`
	CompliancePercent float64 `json:"compliance_percent"`
	Grade             string  `json:"grade"`
}

// ASPMResponse is the ASPM view payload.
type ASPMResponse struct {
	TotalApps int64     `json:"total_apps"`
	AtRisk    int64     `json:"at_risk"`
	Apps      []ASPMApp `json:"apps"`
}

// GetASPM returns per-service application posture.
func (h *Handler) GetASPM(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := ASPMResponse{Apps: []ASPMApp{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance) WHERE coalesce(c.service,'') <> ''
		WITH c.service AS svc,
		     sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS failing,
		     sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS passing
		WHERE failing + passing > 0
		RETURN svc, failing, passing
		ORDER BY failing DESC LIMIT 200`, nil)
	if err != nil {
		log.Warn().Msgf("aspm query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	if recs, err := res.Collect(ctx); err == nil {
		for _, rec := range recs {
			app := ASPMApp{
				Name:    recStr(rec, "svc"),
				Failing: ovInt(rec, "failing"),
				Passing: ovInt(rec, "passing"),
			}
			total := app.Failing + app.Passing
			if total > 0 {
				app.CompliancePercent = float64(app.Passing) / float64(total) * 100.0
			}
			app.Grade = gradeFor(int64(app.CompliancePercent + 0.5))
			if app.Grade == "D" || app.Grade == "F" {
				resp.AtRisk++
			}
			resp.Apps = append(resp.Apps, app)
		}
	}
	resp.TotalApps = int64(len(resp.Apps))

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
