package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Compliance Control Explorer — drill into posture findings by framework →
// control → affected resources, with filters. POST /deepfence/lookup/compliance-controls.

// ComplianceControl is one control aggregated across resources.
type ComplianceControl struct {
	Control   string   `json:"control"`
	Framework string   `json:"framework"`
	Service   string   `json:"service"`
	Severity  string   `json:"severity"`
	Alarm     int64    `json:"alarm"`
	Ok        int64    `json:"ok"`
	Resources []string `json:"resources"`
}

// ComplianceControlsRequest filters the explorer.
type ComplianceControlsRequest struct {
	Framework string `json:"framework"`
	Status    string `json:"status"`
}

// ComplianceControlsResponse is the explorer payload.
type ComplianceControlsResponse struct {
	Frameworks []string            `json:"frameworks"`
	Controls   []ComplianceControl `json:"controls"`
}

// GetComplianceControls returns controls (optionally filtered) with affected resources.
func (h *Handler) GetComplianceControls(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req ComplianceControlsRequest
	_ = httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req)

	resp := ComplianceControlsResponse{Frameworks: []string{}, Controls: []ComplianceControl{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// available frameworks for the dropdown
	if res, err := session.Run(ctx,
		`MATCH (c:CloudCompliance) WHERE coalesce(c.compliance_check_type,'')<>''
		 RETURN DISTINCT c.compliance_check_type AS fw ORDER BY fw`, nil); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, rec := range recs {
				resp.Frameworks = append(resp.Frameworks, recStr(rec, "fw"))
			}
		}
	}

	res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance)
		WHERE ($fw = '' OR c.compliance_check_type = $fw)
		  AND ($status = '' OR c.status = $status)
		  AND NOT (c.title CONTAINS 'managed policies should be attached'
		           OR c.title CONTAINS 'policy should be in use')
		WITH coalesce(c.title, c.control_id, '') AS control,
		     coalesce(c.compliance_check_type,'') AS fw, coalesce(c.service,'') AS service,
		     coalesce(c.severity,'') AS severity,
		     sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS alarm,
		     sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS ok,
		     [x IN collect(DISTINCT CASE WHEN c.status='alarm'
		        THEN coalesce(c.resource, c.resource_id, c.arn, c.node_id, '') END)
		      WHERE x IS NOT NULL AND x <> ''][0..8] AS resources
		RETURN control, fw, service, severity, alarm, ok, resources
		ORDER BY alarm DESC, control LIMIT 400`,
		map[string]interface{}{"fw": req.Framework, "status": req.Status})
	if err != nil {
		log.Warn().Msgf("compliance-controls query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	if recs, err := res.Collect(ctx); err == nil {
		for _, rec := range recs {
			resp.Controls = append(resp.Controls, ComplianceControl{
				Control:   recStr(rec, "control"),
				Framework: recStr(rec, "fw"),
				Service:   recStr(rec, "service"),
				Severity:  recStr(rec, "severity"),
				Alarm:     ovInt(rec, "alarm"),
				Ok:        ovInt(rec, "ok"),
				Resources: recStrList(rec, "resources"),
			})
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
