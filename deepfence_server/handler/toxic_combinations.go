package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Toxic Combination Detection — correlates multiple individually-tolerable
// risks into one critical issue (the attack chains an adversary would chain).
// Built from exposure + data + identity + IOC + vulnerability signals we
// already hold. Each combination stacks 2+ risk factors on one entity.

// ToxicCombination is one stacked-risk finding.
type ToxicCombination struct {
	Title      string   `json:"title"`
	Entity     string   `json:"entity"`
	EntityType string   `json:"entity_type"`
	Severity   string   `json:"severity"`
	RiskScore  int64    `json:"risk_score"`
	Factors    []string `json:"factors"`
}

// ToxicCombinationsResponse is the toxic-combinations page payload.
type ToxicCombinationsResponse struct {
	Critical     int64              `json:"critical"`
	High         int64              `json:"high"`
	Combinations []ToxicCombination `json:"combinations"`
}

// GetToxicCombinations assembles stacked-risk combinations across the graph.
func (h *Handler) GetToxicCombinations(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := ToxicCombinationsResponse{Combinations: []ToxicCombination{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	add := func(c ToxicCombination) {
		resp.Combinations = append(resp.Combinations, c)
		if c.Severity == "critical" {
			resp.Critical++
		} else {
			resp.High++
		}
	}

	// A) Publicly-exposed data store (exposure × data) — escalates if sensitive.
	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		WHERE (coalesce(r.public_ip_address,'') <> '' OR r.bucket_policy_is_public = true)
		  AND any(k IN $dskw WHERE toLower(coalesce(r.node_type,'')) CONTAINS k)
		RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name, coalesce(r.node_type,'') AS type`,
		map[string]interface{}{"dskw": dataStoreKeywords}); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				name := recStr(rec, "name")
				factors := []string{"Internet-exposed", "Data store"}
				sev, score := "high", int64(78)
				if classifySensitivity(name) == "sensitive" {
					factors = append(factors, "Likely sensitive data")
					sev, score = "critical", 92
				}
				add(ToxicCombination{
					Title: "Publicly-exposed data store", Entity: name,
					EntityType: recStr(rec, "type"), Severity: sev, RiskScore: score, Factors: factors,
				})
			}
		}
	}

	// B) Malware IOC on an asset (× exposure if public).
	if res, err := session.Run(ctx, `
		MATCH (a)-[:MATCHES_IOC]->(m:MalwareIOC)
		RETURN coalesce(a.node_name, a.node_id, a.public_ip_address, '') AS name,
		       labels(a)[0] AS type, coalesce(a.public_ip_address,'') AS pub,
		       coalesce(a.bucket_policy_is_public,false) AS pubbucket, m.malware AS malware`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				factors := []string{"Active malware IOC match"}
				if recStr(rec, "pub") != "" {
					factors = append(factors, "Internet-exposed")
				}
				if v, ok := rec.Get("pubbucket"); ok {
					if b, _ := v.(bool); b {
						factors = append(factors, "Public access")
					}
				}
				add(ToxicCombination{
					Title: "Malware indicator on asset", Entity: recStr(rec, "name"),
					EntityType: recStr(rec, "type"), Severity: "critical", RiskScore: 96, Factors: factors,
				})
			}
		}
	}

	// C) Over-privileged / toxic identity (CIEM).
	if res, err := session.Run(ctx, `
		MATCH (i:CloudIAMIdentity)
		WHERE coalesce(i.toxic,false) = true OR coalesce(i.is_admin,false) = true
		RETURN i.name AS name, coalesce(i.identity_type,'identity') AS type,
		       coalesce(i.is_admin,false) AS admin, coalesce(i.toxic,false) AS toxic,
		       coalesce(i.ciem_risk_score,0) AS risk`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				factors := []string{}
				if v, ok := rec.Get("admin"); ok {
					if b, _ := v.(bool); b {
						factors = append(factors, "Admin privileges")
					}
				}
				if v, ok := rec.Get("toxic"); ok {
					if b, _ := v.(bool); b {
						factors = append(factors, "Toxic privilege combination")
					}
				}
				if len(factors) == 0 {
					factors = append(factors, "Elevated privilege")
				}
				risk := ovInt(rec, "risk")
				if risk < 70 {
					risk = 70
				}
				add(ToxicCombination{
					Title: "Over-privileged identity", Entity: recStr(rec, "name"),
					EntityType: recStr(rec, "type"), Severity: "high", RiskScore: risk, Factors: factors,
				})
			}
		}
	}

	// D) Internet-reachable, known-exploited vulnerability (exposure × exploitability).
	if res, err := session.Run(ctx, `
		MATCH (v:Vulnerability)
		WHERE (coalesce(v.cisa_kev,false) OR coalesce(v.vulncheck_kev,false))
		  AND coalesce(v.has_live_connection,false) = true
		RETURN v.cve_id AS cve, coalesce(v.known_ransomware,false) AS ransom LIMIT 50`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				factors := []string{"Internet-reachable", "Known-exploited (KEV)"}
				if v, ok := rec.Get("ransom"); ok {
					if b, _ := v.(bool); b {
						factors = append(factors, "Ransomware-associated")
					}
				}
				add(ToxicCombination{
					Title: "Reachable exploitable vulnerability", Entity: recStr(rec, "cve"),
					EntityType: "Vulnerability", Severity: "critical", RiskScore: 98, Factors: factors,
				})
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
