package handler

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Audit-ready Compliance Packs — framework-mapped posture bundles (CIS / PCI /
// HIPAA / SOC 2 / NIST / GDPR …) with control status, a letter grade, failing-
// control evidence, and a compliance-score-over-time trend. Built on the same
// CloudCompliance nodes as posture; trend points stored as ComplianceSnapshot
// nodes (one per framework per hour). POST /deepfence/lookup/compliance/packs.

// frameworkLabels maps raw compliance_check_type keys to audit-friendly names.
var frameworkLabels = map[string]string{
	"cis":                       "CIS Benchmark",
	"pci":                       "PCI-DSS",
	"hipaa":                     "HIPAA",
	"soc2":                      "SOC 2",
	"soc_2":                     "SOC 2",
	"nist":                      "NIST 800-53",
	"gdpr":                      "GDPR",
	"aws_foundational_security": "AWS Foundational Security",
	"nsa-cisa":                  "NSA-CISA",
}

func frameworkLabel(k string) string {
	if v, ok := frameworkLabels[k]; ok {
		return v
	}
	return upperFirst(k)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	up := []rune(s)
	if up[0] >= 'a' && up[0] <= 'z' {
		up[0] -= 32
	}
	return string(up)
}

// FailingControl is one failing control with its affected-resource count.
type FailingControl struct {
	Control  string `json:"control"`
	Service  string `json:"service"`
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

// CompliancePack is one framework's audit rollup.
type CompliancePack struct {
	Framework  string           `json:"framework"`
	Standard   string           `json:"standard"`
	Total      int64            `json:"total"`
	Passed     int64            `json:"passed"`
	Failed     int64            `json:"failed"`
	Score      int64            `json:"score"`
	Grade      string           `json:"grade"`
	Critical   int64            `json:"critical"`
	High       int64            `json:"high"`
	Medium     int64            `json:"medium"`
	Low        int64            `json:"low"`
	TopFailing []FailingControl `json:"top_failing"`
}

// TrendPoint is one framework's score at a point in time.
type TrendPoint struct {
	Framework string `json:"framework"`
	Score     int64  `json:"score"`
	TS        int64  `json:"ts"`
}

// CompliancePacksResponse is the full audit-pack payload.
type CompliancePacksResponse struct {
	Packs      []CompliancePack `json:"packs"`
	Trend      []TrendPoint     `json:"trend"`
	Overall    int64            `json:"overall"`
	GeneratedA int64            `json:"generated_at"`
}

// computePacks builds the per-framework rollups from CloudCompliance.
func computePacks(ctx context.Context, session neo4j.SessionWithContext) []CompliancePack {
	packs := map[string]*CompliancePack{}

	res, err := session.Run(ctx, `
		MATCH (c:CloudCompliance) WHERE coalesce(c.compliance_check_type,'')<>''
		  AND NOT (c.title CONTAINS 'managed policies should be attached'
		           OR c.title CONTAINS 'policy should be in use')
		WITH c.compliance_check_type AS fw,
		     sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS passed,
		     sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS failed,
		     sum(CASE WHEN c.status='alarm' AND coalesce(c.severity,'')='critical' THEN 1 ELSE 0 END) AS crit,
		     sum(CASE WHEN c.status='alarm' AND coalesce(c.severity,'')='high' THEN 1 ELSE 0 END) AS high,
		     sum(CASE WHEN c.status='alarm' AND coalesce(c.severity,'')='medium' THEN 1 ELSE 0 END) AS med,
		     sum(CASE WHEN c.status='alarm' AND coalesce(c.severity,'')='low' THEN 1 ELSE 0 END) AS low
		RETURN fw, passed, failed, crit, high, med, low ORDER BY fw`, nil)
	if err != nil {
		log.Warn().Err(err).Msg("compliance packs rollup")
		return []CompliancePack{}
	}
	if recs, cerr := res.Collect(ctx); cerr == nil {
		for _, rec := range recs {
			fw := recStr(rec, "fw")
			passed := ovInt(rec, "passed")
			failed := ovInt(rec, "failed")
			total := passed + failed
			var score int64
			if total > 0 {
				score = int64(float64(passed) / float64(total) * 100.0)
			}
			packs[fw] = &CompliancePack{
				Framework: fw, Standard: frameworkLabel(fw),
				Total: total, Passed: passed, Failed: failed, Score: score, Grade: gradeFor(score),
				Critical: ovInt(rec, "crit"), High: ovInt(rec, "high"),
				Medium: ovInt(rec, "med"), Low: ovInt(rec, "low"),
				TopFailing: []FailingControl{},
			}
		}
	}

	// top failing controls per framework (evidence)
	if res2, err2 := session.Run(ctx, `
		MATCH (c:CloudCompliance) WHERE c.status='alarm' AND coalesce(c.compliance_check_type,'')<>''
		  AND NOT (c.title CONTAINS 'managed policies should be attached'
		           OR c.title CONTAINS 'policy should be in use')
		WITH c.compliance_check_type AS fw, coalesce(c.title, c.control_id, '') AS control,
		     coalesce(c.service,'') AS service, coalesce(c.severity,'') AS severity, count(*) AS cnt
		RETURN fw, control, service, severity, cnt ORDER BY cnt DESC`, nil); err2 == nil {
		if recs, cerr := res2.Collect(ctx); cerr == nil {
			for _, rec := range recs {
				fw := recStr(rec, "fw")
				p, ok := packs[fw]
				if !ok || len(p.TopFailing) >= 5 {
					continue
				}
				p.TopFailing = append(p.TopFailing, FailingControl{
					Control: recStr(rec, "control"), Service: recStr(rec, "service"),
					Severity: recStr(rec, "severity"), Count: ovInt(rec, "cnt"),
				})
			}
		}
	}

	out := make([]CompliancePack, 0, len(packs))
	for _, p := range packs {
		out = append(out, *p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score < out[j].Score })
	return out
}

// GetCompliancePacks returns the audit packs + score trend, and records a
// snapshot so the trend accumulates whenever the page is viewed.
func (h *Handler) GetCompliancePacks(w http.ResponseWriter, r *http.Request) {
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

	packs := computePacks(ctx, session)
	writeSnapshots(ctx, session, packs)
	trend := readTrend(ctx, session)

	var passed, total int64
	for _, p := range packs {
		passed += p.Passed
		total += p.Passed + p.Failed
	}
	var overall int64
	if total > 0 {
		overall = int64(float64(passed) / float64(total) * 100.0)
	}

	resp := CompliancePacksResponse{
		Packs: packs, Trend: trend, Overall: overall,
		GeneratedA: time.Now().UnixMilli(),
	}
	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// writeSnapshots records one score point per framework per hour (MERGE on an
// hour bucket key so repeated views update in place rather than pile up).
func writeSnapshots(ctx context.Context, session neo4j.SessionWithContext, packs []CompliancePack) {
	hour := time.Now().UTC().Format("2006-01-02T15")
	points := make([]map[string]interface{}, 0, len(packs))
	for _, p := range packs {
		points = append(points, map[string]interface{}{
			"key": p.Framework + "|" + hour, "framework": p.Framework, "score": p.Score,
		})
	}
	if len(points) == 0 {
		return
	}
	if _, err := session.Run(ctx, `
		UNWIND $points AS pt
		MERGE (s:ComplianceSnapshot{bucket: pt.key})
		ON CREATE SET s.framework=pt.framework, s.ts=TIMESTAMP()
		SET s.score=pt.score`,
		map[string]interface{}{"points": points}); err != nil {
		log.Warn().Err(err).Msg("write compliance snapshots")
	}
	// retention: keep the most recent 500 snapshots overall
	_, _ = session.Run(ctx, `
		MATCH (s:ComplianceSnapshot) WITH s ORDER BY s.ts DESC SKIP 500
		DETACH DELETE s`, nil)
}

// readTrend returns the score time series across frameworks (oldest first).
func readTrend(ctx context.Context, session neo4j.SessionWithContext) []TrendPoint {
	trend := []TrendPoint{}
	res, err := session.Run(ctx, `
		MATCH (s:ComplianceSnapshot)
		RETURN coalesce(s.framework,'') AS framework, coalesce(s.score,0) AS score, coalesce(s.ts,0) AS ts
		ORDER BY ts ASC LIMIT 500`, nil)
	if err != nil {
		log.Warn().Err(err).Msg("read compliance trend")
		return trend
	}
	if recs, cerr := res.Collect(ctx); cerr == nil {
		for _, rec := range recs {
			trend = append(trend, TrendPoint{
				Framework: recStr(rec, "framework"), Score: ovInt(rec, "score"), TS: ovInt(rec, "ts"),
			})
		}
	}
	return trend
}

// RunComplianceSnapshot records a score point per framework for the namespace in
// ctx. Exported for the periodic background snapshotter in main.
func RunComplianceSnapshot(ctx context.Context) error {
	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		return err
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)
	writeSnapshots(ctx, session, computePacks(ctx, session))
	return nil
}
