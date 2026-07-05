package handler

import (
	"net/http"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Reports — an executive, audit-ready security posture report generated from
// the live graph. POST /deepfence/lookup/posture-report.

// ReportMetric is one headline metric.
type ReportMetric struct {
	Label string `json:"label"`
	Value int64  `json:"value"`
}

// PostureReportResponse is the generated report payload (frontend renders +
// exports it client-side).
type PostureReportResponse struct {
	GeneratedAt       string         `json:"generated_at"`
	Grade             string         `json:"grade"`
	SecurityScore     int64          `json:"security_score"`
	CompliancePercent float64        `json:"compliance_percent"`
	Metrics           []ReportMetric `json:"metrics"`
	TopFrameworks     []Benchmark    `json:"top_frameworks"`
}

// Benchmark mirrors the per-framework compliance shape (also used by the
// compliance report) for the report's framework table.
type Benchmark struct {
	Benchmark         string  `json:"benchmark"`
	Passed            int64   `json:"passed"`
	Failed            int64   `json:"failed"`
	CompliancePercent float64 `json:"compliance_percent"`
}

// GetPostureReport assembles a posture report snapshot.
func (h *Handler) GetPostureReport(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := PostureReportResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Metrics:       []ReportMetric{},
		TopFrameworks: []Benchmark{},
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	scalar := func(query string) int64 {
		if rec := readSingle(ctx, session, query); rec != nil {
			return ovInt(rec, "c")
		}
		return 0
	}

	alarm := scalar(`MATCH (c:CloudCompliance) WHERE c.status='alarm' RETURN count(c) AS c`)
	ok := scalar(`MATCH (c:CloudCompliance) WHERE c.status='ok' RETURN count(c) AS c`)
	if ok+alarm > 0 {
		resp.CompliancePercent = float64(ok) / float64(ok+alarm) * 100.0
	}
	exposed := scalar(`MATCH (r:CloudResource) WHERE coalesce(r.public_ip_address,'')<>'' OR r.bucket_policy_is_public=true RETURN count(r) AS c`)
	ioc := scalar(`MATCH (a)-[:MATCHES_IOC]->(:MalwareIOC) RETURN count(DISTINCT a) AS c`)
	toxic := scalar(`MATCH (i:CloudIAMIdentity) WHERE coalesce(i.toxic,false) RETURN count(i) AS c`)

	score := resp.CompliancePercent - float64(toxic)*5 - float64(ioc)*10 - float64(exposed)*2
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	resp.SecurityScore = int64(score + 0.5)
	resp.Grade = gradeFor(resp.SecurityScore)

	resp.Metrics = append(resp.Metrics,
		ReportMetric{"Failing controls", alarm},
		ReportMetric{"Passing controls", ok},
		ReportMetric{"Internet-exposed assets", exposed},
		ReportMetric{"Assets with malware IOC", ioc},
		ReportMetric{"Toxic identities", toxic},
		ReportMetric{"Cloud resources", scalar(`MATCH (r:CloudResource) RETURN count(r) AS c`)},
		ReportMetric{"Cloud identities", scalar(`MATCH (i:CloudIAMIdentity) RETURN count(i) AS c`)},
		ReportMetric{"Open remediations", scalar(`MATCH (t:RemediationTask) WHERE t.status='open' RETURN count(t) AS c`)},
	)

	// per-framework compliance
	if res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance) WHERE coalesce(c.compliance_check_type,'') <> ''
		WITH c.compliance_check_type AS fw,
		     sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS passed,
		     sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS failed
		WHERE passed + failed > 0
		RETURN fw, passed, failed ORDER BY failed DESC LIMIT 10`, nil); err == nil {
		if recs, _ := res.Collect(ctx); recs != nil {
			for _, rec := range recs {
				b := Benchmark{Benchmark: recStr(rec, "fw"), Passed: ovInt(rec, "passed"), Failed: ovInt(rec, "failed")}
				if b.Passed+b.Failed > 0 {
					b.CompliancePercent = float64(b.Passed) / float64(b.Passed+b.Failed) * 100.0
				}
				resp.TopFrameworks = append(resp.TopFrameworks, b)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
