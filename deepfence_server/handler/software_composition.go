package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// SCAComponent is one open-source dependency with its known vulnerabilities.
type SCAComponent struct {
	Package     string `json:"package"`
	Version     string `json:"version"`
	VulnCount   int64  `json:"vuln_count"`
	MaxSeverity string `json:"max_severity"`
	MaxRisk     int64  `json:"max_risk"`
	KEV         bool   `json:"kev"`
}

// SoftwareCompositionResponse is the SCA (Software Composition Analysis) view —
// vulnerable OSS dependencies, derived from vulnerability findings grouped by
// the package that introduced them.
type SoftwareCompositionResponse struct {
	VulnerableComponents int64          `json:"vulnerable_components"`
	CriticalComponents   int64          `json:"critical_components"`
	TotalCVEs            int64          `json:"total_cves"`
	Components           []SCAComponent `json:"components"`
}

// GetSoftwareComposition returns vulnerable open-source components (SCA),
// aggregated from Vulnerability findings by their caused-by package. Data
// appears once a vulnerability scan runs; the unified-risk enrichment ranks it.
func (h *Handler) GetSoftwareComposition(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := SoftwareCompositionResponse{Components: []SCAComponent{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if rec := readSingle(ctx, session,
		`MATCH (v:Vulnerability) WHERE coalesce(v.cve_caused_by_package,'') <> ''
		 RETURN count(DISTINCT v.cve_caused_by_package) AS comps, count(v) AS cves`); rec != nil {
		resp.VulnerableComponents = ovInt(rec, "comps")
		resp.TotalCVEs = ovInt(rec, "cves")
	}

	if res, err := session.Run(ctx, `
		MATCH (v:Vulnerability)
		WHERE coalesce(v.cve_caused_by_package,'') <> ''
		WITH v.cve_caused_by_package AS pkg,
		     count(v) AS vuln_count,
		     max(coalesce(v.df_risk_score,0)) AS max_risk,
		     max(coalesce(v.cve_cvss_score,0.0)) AS max_cvss,
		     (CASE WHEN any(x IN collect(coalesce(v.cisa_kev,false)) WHERE x = true)
		           OR any(x IN collect(coalesce(v.vulncheck_kev,false)) WHERE x = true)
		      THEN true ELSE false END) AS kev
		RETURN pkg, vuln_count, max_risk, max_cvss, kev
		ORDER BY max_risk DESC, vuln_count DESC LIMIT 300`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				pkg := recStr(rec, "pkg")
				name, version := splitPackage(pkg)
				c := SCAComponent{
					Package:   name,
					Version:   version,
					VulnCount: ovInt(rec, "vuln_count"),
					MaxRisk:   ovInt(rec, "max_risk"),
				}
				if v, ok := rec.Get("kev"); ok {
					c.KEV, _ = v.(bool)
				}
				if v, ok := rec.Get("max_cvss"); ok {
					if f, ok := v.(float64); ok {
						c.MaxSeverity = cvssBand(f)
					}
				}
				if c.MaxRisk >= 80 {
					resp.CriticalComponents++
				}
				resp.Components = append(resp.Components, c)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// splitPackage parses "name:version" / "name@version" into (name, version).
func splitPackage(pkg string) (string, string) {
	for _, sep := range []string{"@", ":"} {
		if i := strings.LastIndex(pkg, sep); i > 0 {
			return pkg[:i], pkg[i+1:]
		}
	}
	return pkg, ""
}

// cvssBand maps a CVSS score to a severity band.
func cvssBand(s float64) string {
	switch {
	case s >= 9.0:
		return "critical"
	case s >= 7.0:
		return "high"
	case s >= 4.0:
		return "medium"
	case s > 0:
		return "low"
	default:
		return ""
	}
}
