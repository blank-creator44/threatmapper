package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ComplianceBenchmark is the pass/fail posture for one framework.
type ComplianceBenchmark struct {
	Benchmark         string  `json:"benchmark"`
	Total             int64   `json:"total"`
	Passed            int64   `json:"passed"`
	Failed            int64   `json:"failed"`
	Skipped           int64   `json:"skipped"`
	CompliancePercent float64 `json:"compliance_percent"`
}

// ComplianceControlRow is a failing control (grouped) for the report.
type ComplianceControlRow struct {
	Control  string `json:"control"`
	Service  string `json:"service"`
	Severity string `json:"severity"`
	Failed   int64  `json:"failed"`
}

// ComplianceReportResponse is the compliance-report payload (auditor view).
type ComplianceReportResponse struct {
	Benchmarks         []ComplianceBenchmark  `json:"benchmarks"`
	TopFailingControls []ComplianceControlRow `json:"top_failing_controls"`
}

// GetComplianceReport aggregates posture findings into per-framework compliance
// (SOC2/PCI/NIST/CIS/AWS-FSBP/GDPR) for an exportable auditor report.
func (h *Handler) GetComplianceReport(w http.ResponseWriter, r *http.Request) {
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

	resp := ComplianceReportResponse{
		Benchmarks:         []ComplianceBenchmark{},
		TopFailingControls: []ComplianceControlRow{},
	}

	if res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance)
		RETURN coalesce(c.compliance_check_type,'unknown') AS benchmark, count(*) AS total,
		       sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS passed,
		       sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS failed,
		       sum(CASE WHEN c.status='skip' THEN 1 ELSE 0 END) AS skipped
		ORDER BY total DESC`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				b := ComplianceBenchmark{
					Total: ovInt(rec, "total"), Passed: ovInt(rec, "passed"),
					Failed: ovInt(rec, "failed"), Skipped: ovInt(rec, "skipped"),
				}
				if v, ok := rec.Get("benchmark"); ok {
					b.Benchmark, _ = v.(string)
				}
				if b.Passed+b.Failed > 0 {
					b.CompliancePercent = float64(b.Passed) / float64(b.Passed+b.Failed) * 100.0
				}
				resp.Benchmarks = append(resp.Benchmarks, b)
			}
		}
	}

	// top failing controls — exclude the AWS-managed-policy noise
	if res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance)
		WHERE c.status='alarm'
		  AND NOT (c.title CONTAINS 'managed policies should be attached'
		           OR c.title CONTAINS 'policy should be in use')
		RETURN coalesce(c.title, c.control_id) AS control, coalesce(c.service,'') AS service,
		       coalesce(c.severity,'') AS severity, count(*) AS cnt
		ORDER BY cnt DESC LIMIT 25`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				row := ComplianceControlRow{Failed: ovInt(rec, "cnt")}
				if v, ok := rec.Get("control"); ok {
					row.Control, _ = v.(string)
				}
				if v, ok := rec.Get("service"); ok {
					row.Service, _ = v.(string)
				}
				if v, ok := rec.Get("severity"); ok {
					row.Severity, _ = v.(string)
				}
				resp.TopFailingControls = append(resp.TopFailingControls, row)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
