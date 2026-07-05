package handler

import (
	"net/http"
	"sort"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Security Graph & Attack Path Analysis — the visual attack chains an adversary
// would traverse, assembled from the exposure / identity / data / threat /
// vulnerability signals already in the graph. Each path is an ordered chain of
// nodes (internet → exposed resource → identity/vuln → crown-jewel data).
// POST /deepfence/lookup/attack-paths.

// PathNode is one hop in an attack chain.
type PathNode struct {
	Label  string `json:"label"`
	Type   string `json:"type"` // internet | asset | identity | vuln | data | threat
	Detail string `json:"detail"`
}

// AttackPath is one exploitable chain.
type AttackPath struct {
	Title    string     `json:"title"`
	Severity string     `json:"severity"`
	Risk     int64      `json:"risk"`
	Nodes    []PathNode `json:"nodes"`
}

// AttackPathsResponse is the security-graph payload.
type AttackPathsResponse struct {
	Critical int64        `json:"critical"`
	High     int64        `json:"high"`
	Paths    []AttackPath `json:"paths"`
}

// GetAttackPaths assembles ranked attack chains across the security graph.
func (h *Handler) GetAttackPaths(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := AttackPathsResponse{Paths: []AttackPath{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	internet := PathNode{Label: "Internet", Type: "internet", Detail: "0.0.0.0/0"}
	add := func(p AttackPath) { resp.Paths = append(resp.Paths, p) }

	collect := func(q string, params map[string]interface{}, fn func(*neo4j.Record)) {
		res, err := session.Run(ctx, q, params)
		if err != nil {
			log.Warn().Msgf("attack-path query: %v", err)
			return
		}
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				fn(rec)
			}
		}
	}

	// Internet → publicly-exposed asset → (sensitive data | compromise)
	collect(`MATCH (r:CloudResource)
		WHERE coalesce(r.public_ip_address,'')<>'' OR r.bucket_policy_is_public=true
		RETURN coalesce(r.node_name,r.node_id,'') AS name, coalesce(r.node_type,'') AS type,
		       coalesce(r.bucket_policy_is_public,false) AS pubbucket,
		       coalesce(r.malware_ioc_match,false) AS ioc`, nil, func(rec *neo4j.Record) {
		name := recStr(rec, "name")
		typ := recStr(rec, "type")
		isData := false
		lt := strings.ToLower(typ)
		for _, k := range dataStoreKeywords {
			if strings.Contains(lt, k) {
				isData = true
				break
			}
		}
		nodes := []PathNode{internet, {Label: name, Type: "asset", Detail: typ + " · public"}}
		sev, risk := "high", int64(75)
		iocMatch := false
		if v, ok := rec.Get("ioc"); ok {
			iocMatch, _ = v.(bool)
		}
		if iocMatch {
			nodes = append(nodes, PathNode{Label: "Malware IOC", Type: "threat", Detail: "known C2 indicator"})
			sev, risk = "critical", 96
		} else if isData {
			label := "Data store"
			if classifySensitivity(name) == "sensitive" {
				label = "Sensitive data"
				sev, risk = "critical", 92
			}
			nodes = append(nodes, PathNode{Label: label, Type: "data", Detail: "reachable from internet"})
		}
		add(AttackPath{Title: "Public exposure of " + name, Severity: sev, Risk: risk, Nodes: nodes})
	})

	// Over-privileged identity → admin → account-wide blast radius
	collect(`MATCH (i:CloudIAMIdentity)
		WHERE coalesce(i.toxic,false)=true OR coalesce(i.is_admin,false)=true
		RETURN i.name AS name, coalesce(i.identity_type,'identity') AS type,
		       coalesce(i.ciem_risk_score,0) AS risk LIMIT 25`, nil, func(rec *neo4j.Record) {
		name := recStr(rec, "name")
		risk := ovInt(rec, "risk")
		if risk < 70 {
			risk = 70
		}
		add(AttackPath{
			Title: "Privilege escalation via " + name, Severity: "high", Risk: risk,
			Nodes: []PathNode{
				{Label: name, Type: "identity", Detail: recStr(rec, "type")},
				{Label: "Admin privilege", Type: "identity", Detail: "over-privileged"},
				{Label: "Account-wide access", Type: "data", Detail: "blast radius"},
			}})
	})

	// Internet → reachable host → known-exploited vulnerability
	collect(`MATCH (v:Vulnerability)
		WHERE (coalesce(v.cisa_kev,false) OR coalesce(v.vulncheck_kev,false))
		  AND coalesce(v.has_live_connection,false)=true
		RETURN v.cve_id AS cve, coalesce(v.known_ransomware,false) AS ransom LIMIT 25`, nil,
		func(rec *neo4j.Record) {
			nodes := []PathNode{internet,
				{Label: "Reachable host", Type: "asset", Detail: "internet-facing"},
				{Label: recStr(rec, "cve"), Type: "vuln", Detail: "known-exploited (KEV)"}}
			add(AttackPath{Title: "Exploitable vuln " + recStr(rec, "cve"), Severity: "critical", Risk: 98, Nodes: nodes})
		})

	sort.SliceStable(resp.Paths, func(i, j int) bool { return resp.Paths[i].Risk > resp.Paths[j].Risk })
	for _, p := range resp.Paths {
		if p.Severity == "critical" {
			resp.Critical++
		} else {
			resp.High++
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
