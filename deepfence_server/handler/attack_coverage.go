package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// MITRE ATT&CK Coverage Matrix — visualizes which ATT&CK techniques Kyro9
// detects, mapped to the capability that covers each. Live runtime detections
// are overlaid per technique. POST /deepfence/lookup/attack-coverage.

// CoverageTechnique is one ATT&CK technique + Kyro9 coverage.
type CoverageTechnique struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Covered    bool   `json:"covered"`
	Capability string `json:"capability"`
	Active     int64  `json:"active"`
}

// CoverageTactic groups techniques under an ATT&CK tactic.
type CoverageTactic struct {
	Tactic     string              `json:"tactic"`
	Techniques []CoverageTechnique `json:"techniques"`
}

// AttackCoverageResponse is the coverage-matrix payload.
type AttackCoverageResponse struct {
	CoveredCount    int64            `json:"covered_count"`
	TotalCount      int64            `json:"total_count"`
	CoveragePercent float64          `json:"coverage_percent"`
	Tactics         []CoverageTactic `json:"tactics"`
}

// attackMatrix is Kyro9's curated ATT&CK coverage map (honest to capabilities).
var attackMatrix = []CoverageTactic{
	{"Initial Access", []CoverageTechnique{
		{"T1190", "Exploit Public-Facing App", true, "Exposure + Vulnerability", 0},
		{"T1078", "Valid Accounts", true, "CIEM", 0},
	}},
	{"Execution", []CoverageTechnique{
		{"T1059", "Command & Scripting Interpreter", true, "Runtime CDR", 0},
		{"T1204", "User Execution", false, "", 0},
	}},
	{"Persistence", []CoverageTechnique{
		{"T1505", "Server Software Component (webshell)", true, "Runtime CDR", 0},
		{"T1136", "Create Account", false, "", 0},
	}},
	{"Privilege Escalation", []CoverageTechnique{
		{"T1548", "Abuse Elevation Control", true, "Runtime CDR", 0},
		{"T1078.004", "Cloud Admin Accounts", true, "CIEM / Effective Access", 0},
	}},
	{"Defense Evasion", []CoverageTechnique{
		{"T1562", "Impair Defenses (logging off)", true, "Posture / Compliance", 0},
		{"T1070", "Indicator Removal", false, "", 0},
	}},
	{"Credential Access", []CoverageTechnique{
		{"T1003", "OS Credential Dumping", true, "Runtime CDR", 0},
		{"T1552", "Unsecured Credentials", true, "Secrets Scanning", 0},
	}},
	{"Discovery", []CoverageTechnique{
		{"T1580", "Cloud Infrastructure Discovery", true, "Asset Inventory", 0},
		{"T1046", "Network Service Discovery", false, "", 0},
	}},
	{"Lateral Movement", []CoverageTechnique{
		{"T1021", "Remote Services", true, "CIEM assume-role paths", 0},
		{"T1550", "Use Alternate Auth Material", false, "", 0},
	}},
	{"Command & Control", []CoverageTechnique{
		{"T1071", "Application Layer Protocol (C2)", true, "Runtime CDR + Threat Intel", 0},
		{"T1105", "Ingress Tool Transfer", true, "Runtime CDR", 0},
	}},
	{"Exfiltration", []CoverageTechnique{
		{"T1530", "Data from Cloud Storage", true, "DSPM", 0},
		{"T1567", "Exfiltration Over Web Service", false, "", 0},
	}},
	{"Impact", []CoverageTechnique{
		{"T1496", "Resource Hijacking (cryptomining)", true, "Runtime CDR", 0},
		{"T1486", "Data Encrypted for Impact (ransomware)", true, "Threat Intel", 0},
	}},
}

// GetAttackCoverage returns the ATT&CK coverage matrix with live overlays.
func (h *Handler) GetAttackCoverage(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	// live detections per technique id (from runtime alerts).
	active := map[string]int64{}
	if nc, err := directory.Neo4jClient(ctx); err == nil {
		session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
		if res, err := session.Run(ctx,
			`MATCH (a:RuntimeAlert) WHERE coalesce(a.technique,'')<>''
			 RETURN a.technique AS tech, count(*) AS c`, nil); err == nil {
			if recs, _ := res.Collect(ctx); recs != nil {
				for _, rec := range recs {
					active[recStr(rec, "tech")] = ovInt(rec, "c")
				}
			}
		}
		session.Close(ctx)
	}

	resp := AttackCoverageResponse{Tactics: make([]CoverageTactic, 0, len(attackMatrix))}
	for _, t := range attackMatrix {
		tactic := CoverageTactic{Tactic: t.Tactic, Techniques: make([]CoverageTechnique, 0, len(t.Techniques))}
		for _, tech := range t.Techniques {
			resp.TotalCount++
			if tech.Covered {
				resp.CoveredCount++
			}
			// overlay any live runtime detections whose technique string carries this id
			for k, v := range active {
				if strings.Contains(k, tech.ID) {
					tech.Active += v
				}
			}
			tactic.Techniques = append(tactic.Techniques, tech)
		}
		resp.Tactics = append(resp.Tactics, tactic)
	}
	if resp.TotalCount > 0 {
		resp.CoveragePercent = float64(resp.CoveredCount) / float64(resp.TotalCount) * 100.0
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
