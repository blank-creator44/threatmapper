package handler

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Cloud Topology / Data-Flow Visualizer — a Wiz.io-style auto-generated map of the
// connected cloud environment. CloudResource nodes carry NO relationship edges in
// the graph (connections are implicit in properties), so this handler SYNTHESIZES
// the topology in Go from those properties:
//   - VPC / Subnet container nodes are derived from `vpc_id` / `subnet_id` values.
//   - Security-group membership is derived by extracting `sg-…` ids from the
//     stringified-JSON fields (`vpc_security_group_ids`, `security_groups`).
//   - Internet exposure: VERIFIED when a `aws_vpc_security_group_rule` CloudResource
//     (ingested per-rule, with from_port/to_port/ip_protocol/cidr_ipv4) shows an ingress
//     rule open to 0.0.0.0/0 or ::/0 on the resource's security group — the actual port is
//     disclosed. Falls back to the coarser `public_ip_address` / is_ingress_open / public
//     bucket signal (HEURISTIC) when rule-level data isn't present (e.g. pre-upgrade scans).
// Lateral (source→target) attack-path hops remain a HEURISTIC (same-VPC / shared-SG
// co-location) since SG-to-SG reference rules aren't captured by the scanner today — every
// TopoAttackPath is tagged `confidence: "verified"|"heuristic"` so the UI never overstates
// certainty the data doesn't support.
// POST /deepfence/lookup/cloud-topology  (optional body: {"account_id":"...","provider":"aws"}).

const topoNodeCap = 2000

var sgIDRe = regexp.MustCompile(`sg-[0-9A-Za-z_-]+`)

// TopoNodeData is one canonical node (Cytoscape/G6 "elements" contract).
type TopoNodeData struct {
	ID      string            `json:"id"`
	Label   string            `json:"label"`
	Type    string            `json:"type"` // internet|vpc|subnet|ec2|rds|elb|igw|sg|storage|lambda|other
	Parent  string            `json:"parent,omitempty"`
	Status  string            `json:"status"`
	Account string            `json:"account"`
	Region  string            `json:"region"`
	Risk    []string          `json:"risk"` // public|unencrypted|ioc|open_ingress
	Details map[string]string `json:"details"`
}

// TopoNode wraps node data.
type TopoNode struct {
	Data TopoNodeData `json:"data"`
}

// TopoEdgeData is one canonical edge.
type TopoEdgeData struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Label  string `json:"label,omitempty"`
	Type   string `json:"type"` // contains|hosts|secured_by|exposure
}

// TopoEdge wraps edge data.
type TopoEdge struct {
	Data TopoEdgeData `json:"data"`
}

// TopoElements is the graph payload.
type TopoElements struct {
	Nodes []TopoNode `json:"nodes"`
	Edges []TopoEdge `json:"edges"`
}

// TopoAttackPath is one derived Internet→exposed→sensitive reachability chain.
type TopoAttackPath struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`   // critical|high
	Confidence string   `json:"confidence"` // verified (real open SG rule) | heuristic (co-location only)
	Reason     string   `json:"reason"`
	Nodes      []string `json:"nodes"` // ordered node ids (internet → hop → target)
	Edges      []string `json:"edges"` // edge ids along the path
}

// TopologyResponse is the Data-Flow page payload.
type TopologyResponse struct {
	Elements  TopoElements     `json:"elements"`
	Stats     map[string]int   `json:"stats"`
	Accounts  []string         `json:"accounts"`
	Paths     []TopoAttackPath `json:"paths"`
	Truncated bool             `json:"truncated"`
}

// sgIngressRule is one internet-open ingress rule on a security group, sourced from an
// `aws_vpc_security_group_rule` CloudResource. Only rules with cidr 0.0.0.0/0 or ::/0 and
// is_egress=false are kept — these are the ones that make a resource VERIFIED-exposed.
type sgIngressRule struct {
	fromPort, toPort *int64
	protocol         string
	cidr             string // the actual matched CIDR ("0.0.0.0/0" or "::/0") — never assume IPv4
}

func (r sgIngressRule) label() string {
	proto := strings.ToLower(r.protocol)
	protoLabel := proto
	if proto == "-1" || proto == "" {
		protoLabel = "all"
	}
	var port string
	switch {
	case r.fromPort == nil || r.toPort == nil:
		port = protoLabel + "/all"
	case *r.fromPort == *r.toPort:
		port = protoLabel + "/" + strconv.FormatInt(*r.fromPort, 10)
	default:
		port = protoLabel + "/" + strconv.FormatInt(*r.fromPort, 10) + "-" + strconv.FormatInt(*r.toPort, 10)
	}
	return r.cidr + " → " + port
}

// topoType maps a raw node_type (== resource_id / steampipe table) to a canonical type.
// Order matters: security_group & subnet also contain "vpc", so test them first.
func topoType(nt string) string {
	t := strings.ToLower(nt)
	switch {
	case strings.Contains(t, "security_group_rule"):
		return "sgrule" // metadata only — never rendered as its own node
	case strings.Contains(t, "security_group"):
		return "sg"
	case strings.Contains(t, "subnet"):
		return "subnet"
	case strings.Contains(t, "internet_gateway"):
		return "igw"
	case strings.Contains(t, "vpc"):
		return "vpc"
	case strings.Contains(t, "load_balancer"), strings.Contains(t, "elb"), strings.Contains(t, "cloudfront"):
		return "elb"
	case strings.Contains(t, "rds"), strings.Contains(t, "db_instance"), strings.Contains(t, "db_cluster"),
		strings.Contains(t, "dynamodb"), strings.Contains(t, "redshift"), strings.Contains(t, "elasticache"),
		strings.Contains(t, "sql_database"):
		return "rds"
	case strings.Contains(t, "ec2_instance"), strings.Contains(t, "compute_instance"),
		strings.Contains(t, "virtual_machine"), strings.Contains(t, "eks"), strings.Contains(t, "ecs"):
		return "ec2"
	case strings.Contains(t, "lambda"), strings.Contains(t, "function"):
		return "lambda"
	case strings.Contains(t, "s3"), strings.Contains(t, "bucket"), strings.Contains(t, "storage"),
		strings.Contains(t, "efs"), strings.Contains(t, "ebs"), strings.Contains(t, "volume"),
		strings.Contains(t, "ecr"), strings.Contains(t, "sqs"), strings.Contains(t, "sns"), strings.Contains(t, "kms"):
		return "storage"
	default:
		return "other"
	}
}

// topoRawResource is a flat CloudResource row pulled from the graph.
type topoRawResource struct {
	id, name, ntype, account, region string
	vpcID, subnetID, groupID, resID  string
	publicIP, privateIP, instType    string
	openIngress, publicBucket, ioc   bool
	encrypted                        bool
	sgIDsRaw, sgsRaw                 string
	// aws_vpc_security_group_rule fields (node_type=="sgrule" rows only)
	cidrIpv4, cidrIpv6, ipProtocol string
	isEgressRule                   bool
	fromPort, toPort               *int64
}

// GetCloudTopology builds the synthesized cloud data-flow graph.
func (h *Handler) GetCloudTopology(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	// optional filter
	var body struct {
		AccountID string `json:"account_id"`
		Provider  string `json:"provider"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	resp := TopologyResponse{
		Elements: TopoElements{Nodes: []TopoNode{}, Edges: []TopoEdge{}},
		Stats:    map[string]int{}, Accounts: []string{},
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	where := ""
	params := map[string]interface{}{}
	if body.AccountID != "" {
		where = "WHERE coalesce(r.account_id,'') = $acc"
		params["acc"] = body.AccountID
	}
	res, err := session.Run(ctx, `
		MATCH (r:CloudResource) `+where+`
		RETURN coalesce(r.node_id,'') AS id,
		       coalesce(r.node_name, r.resource_id, r.node_id,'') AS name,
		       coalesce(r.node_type,'') AS ntype,
		       coalesce(r.account_id,'') AS account,
		       coalesce(r.cloud_region, r.region,'') AS region,
		       coalesce(r.vpc_id,'') AS vpc_id,
		       coalesce(r.subnet_id, r.subnet,'') AS subnet_id,
		       coalesce(r.group_id,'') AS group_id,
		       coalesce(r.resource_id,'') AS resource_id,
		       coalesce(r.public_ip_address,'') AS public_ip,
		       coalesce(r.private_ip_address,'') AS private_ip,
		       coalesce(r.instance_type,'') AS instance_type,
		       coalesce(r.is_ingress_open,false) AS open_ingress,
		       coalesce(r.bucket_policy_is_public,false) AS public_bucket,
		       coalesce(r.is_encrypted,true) AS encrypted,
		       coalesce(r.malware_ioc_match,false) AS ioc,
		       r.vpc_security_group_ids AS sg_ids_raw,
		       r.security_groups AS sgs_raw,
		       coalesce(r.cidr_ipv4,'') AS cidr_ipv4,
		       coalesce(r.cidr_ipv6,'') AS cidr_ipv6,
		       coalesce(r.ip_protocol,'') AS ip_protocol,
		       coalesce(r.is_egress,false) AS is_egress_rule,
		       r.from_port AS from_port,
		       r.to_port AS to_port`, params)
	if err != nil {
		log.Warn().Msgf("cloud-topology query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}

	rows := make([]topoRawResource, 0, len(recs))
	accSet := map[string]struct{}{}
	for _, rec := range recs {
		enc, _ := recBool(rec, "encrypted")
		oi, _ := recBool(rec, "open_ingress")
		pb, _ := recBool(rec, "public_bucket")
		ioc, _ := recBool(rec, "ioc")
		isEgressRule, _ := recBool(rec, "is_egress_rule")
		row := topoRawResource{
			id: recStr(rec, "id"), name: recStr(rec, "name"), ntype: recStr(rec, "ntype"),
			account: recStr(rec, "account"), region: recStr(rec, "region"),
			vpcID: recStr(rec, "vpc_id"), subnetID: recStr(rec, "subnet_id"),
			groupID: recStr(rec, "group_id"), resID: recStr(rec, "resource_id"),
			publicIP: recStr(rec, "public_ip"), privateIP: recStr(rec, "private_ip"),
			instType:    recStr(rec, "instance_type"),
			openIngress: oi, publicBucket: pb, ioc: ioc, encrypted: enc,
			sgIDsRaw: recToStr(rec, "sg_ids_raw"), sgsRaw: recToStr(rec, "sgs_raw"),
			cidrIpv4: recStr(rec, "cidr_ipv4"), cidrIpv6: recStr(rec, "cidr_ipv6"),
			ipProtocol: recStr(rec, "ip_protocol"), isEgressRule: isEgressRule,
			fromPort: recInt64Ptr(rec, "from_port"), toPort: recInt64Ptr(rec, "to_port"),
		}
		if row.id == "" {
			continue
		}
		rows = append(rows, row)
		if row.account != "" {
			accSet[row.account] = struct{}{}
		}
	}

	// sgIngressOpen: security-group group_id -> ingress rules open to the internet
	// (0.0.0.0/0 or ::/0). Built from `aws_vpc_security_group_rule` rows — real AWS rule
	// data, not a heuristic. Any resource whose SG has an entry here is VERIFIED exposed.
	sgIngressOpen := map[string][]sgIngressRule{}
	for _, row := range rows {
		if topoType(row.ntype) != "sgrule" || row.isEgressRule || row.groupID == "" {
			continue
		}
		matchedCidr := ""
		switch {
		case row.cidrIpv4 == "0.0.0.0/0":
			matchedCidr = "0.0.0.0/0"
		case row.cidrIpv6 == "::/0":
			matchedCidr = "::/0"
		default:
			continue
		}
		sgIngressOpen[row.groupID] = append(sgIngressOpen[row.groupID], sgIngressRule{
			fromPort: row.fromPort, toPort: row.toPort, protocol: row.ipProtocol, cidr: matchedCidr,
		})
	}

	// ---- build nodes/edges ----
	nodeSet := map[string]bool{}      // id -> present
	edgeKey := map[string]string{}    // dedupe key -> edge id
	sgByKey := map[string]string{}    // sg friendly id (resource_id/group_id) -> node_id
	typeCount := map[string]int{}
	sgIDsByID := map[string][]string{} // node_id -> referenced sg friendly ids
	rowByID := map[string]topoRawResource{}
	exposureEdge := map[string]string{} // resource node_id -> internet exposure edge id

	addNode := func(d TopoNodeData) {
		if d.ID == "" || nodeSet[d.ID] {
			return
		}
		nodeSet[d.ID] = true
		if d.Risk == nil {
			d.Risk = []string{}
		}
		if d.Details == nil {
			d.Details = map[string]string{}
		}
		resp.Elements.Nodes = append(resp.Elements.Nodes, TopoNode{Data: d})
		typeCount[d.Type]++
	}
	addEdge := func(src, tgt, typ, label string) string {
		if src == "" || tgt == "" || src == tgt {
			return ""
		}
		key := src + "|" + tgt + "|" + typ
		if id, ok := edgeKey[key]; ok {
			return id
		}
		id := "e" + toStrLen(len(edgeKey)+1)
		edgeKey[key] = id
		resp.Elements.Edges = append(resp.Elements.Edges, TopoEdge{Data: TopoEdgeData{
			ID: id, Source: src, Target: tgt, Type: typ, Label: label,
		}})
		return id
	}
	vpcNodeID := func(v string) string { return "vpc::" + v }
	subnetNodeID := func(s string) string { return "subnet::" + s }

	// first pass: register SG nodes so membership edges can resolve
	for _, row := range rows {
		if topoType(row.ntype) == "sg" {
			if row.resID != "" {
				sgByKey[row.resID] = row.id
			}
			if row.groupID != "" {
				sgByKey[row.groupID] = row.id
			}
		}
	}

	// synthesize an Internet node lazily
	internetAdded := false
	ensureInternet := func() string {
		if !internetAdded {
			addNode(TopoNodeData{ID: "internet", Label: "Internet", Type: "internet", Status: "unknown"})
			internetAdded = true
		}
		return "internet"
	}

	// second pass: resources + containers + edges
	exposed := 0
	for _, row := range rows {
		ct := topoType(row.ntype)

		// VPC/subnet are containers, not standalone nodes; sgrule rows are reachability
		// metadata only (already consumed into sgIngressOpen above) — never rendered.
		if ct == "vpc" || ct == "subnet" || ct == "sgrule" {
			continue
		}

		mySGs := extractSGIDs(row.sgIDsRaw, row.sgsRaw)
		var verifiedPorts []string
		for _, sg := range mySGs {
			for _, ir := range sgIngressOpen[sg] {
				verifiedPorts = append(verifiedPorts, ir.label())
			}
		}
		verified := len(verifiedPorts) > 0

		risk := []string{}
		public := row.publicIP != "" || row.publicBucket
		if public {
			risk = append(risk, "public")
		}
		if !row.encrypted {
			risk = append(risk, "unencrypted")
		}
		if row.openIngress {
			risk = append(risk, "open_ingress")
		}
		if verified {
			risk = append(risk, "internet_exposed_verified")
		}
		if row.ioc {
			risk = append(risk, "ioc")
		}
		status := "running"
		if ct == "sg" {
			status = "unknown"
		}
		details := map[string]string{"raw_type": row.ntype}
		if row.privateIP != "" {
			details["private_ip"] = row.privateIP
		}
		if row.publicIP != "" {
			details["public_ip"] = row.publicIP
		}
		if row.instType != "" {
			details["instance_type"] = row.instType
		}
		if row.vpcID != "" {
			details["vpc"] = row.vpcID
		}

		parent := ""
		if row.subnetID != "" {
			parent = subnetNodeID(row.subnetID)
		} else if row.vpcID != "" {
			parent = vpcNodeID(row.vpcID)
		}

		addNode(TopoNodeData{
			ID: row.id, Label: row.name, Type: ct, Parent: parent,
			Status: status, Account: row.account, Region: row.region,
			Risk: risk, Details: details,
		})
		rowByID[row.id] = row
		sgIDsByID[row.id] = mySGs

		// containment: VPC -> Subnet -> resource
		if row.vpcID != "" {
			addNode(TopoNodeData{ID: vpcNodeID(row.vpcID), Label: row.vpcID, Type: "vpc",
				Status: "unknown", Account: row.account, Region: row.region})
			if row.subnetID != "" {
				addNode(TopoNodeData{ID: subnetNodeID(row.subnetID), Label: row.subnetID, Type: "subnet",
					Parent: vpcNodeID(row.vpcID), Status: "unknown", Account: row.account, Region: row.region})
				addEdge(vpcNodeID(row.vpcID), subnetNodeID(row.subnetID), "contains", "")
				addEdge(subnetNodeID(row.subnetID), row.id, "hosts", "")
			} else {
				addEdge(vpcNodeID(row.vpcID), row.id, "contains", "")
			}
		} else if row.subnetID != "" {
			addNode(TopoNodeData{ID: subnetNodeID(row.subnetID), Label: row.subnetID, Type: "subnet", Status: "unknown"})
			addEdge(subnetNodeID(row.subnetID), row.id, "hosts", "")
		}

		// security-group membership (extract sg-… ids from the JSON-string fields)
		if ct != "sg" {
			for _, sgID := range sgIDsByID[row.id] {
				if tgt, ok := sgByKey[sgID]; ok {
					addEdge(row.id, tgt, "secured_by", "sg")
				}
			}
		}

		// internet exposure — prefer the VERIFIED (real SG-rule) label when we have one.
		if verified || public || row.openIngress {
			lbl := "public"
			if row.openIngress {
				lbl = "0.0.0.0/0"
			}
			if verified {
				lbl = strings.Join(dedupeStrings(verifiedPorts), "; ")
			}
			exposureEdge[row.id] = addEdge(ensureInternet(), row.id, "exposure", lbl)
			exposed++
		}
	}

	// ---- derive attack paths ----
	// Two kinds, clearly distinguished by `confidence`:
	//  - "verified": the target itself has a real, open-to-the-internet SG ingress rule —
	//    Internet -> target directly, no assumption involved.
	//  - "heuristic": Internet -> exposed compute/LB -> sensitive store, where the lateral
	//    hop is inferred from same-VPC/shared-SG co-location (no SG-reference-rule data
	//    exists yet to confirm the hop is actually permitted).
	resp.Paths = buildTopoAttackPaths(rowByID, sgIDsByID, sgIngressOpen, exposureEdge, addEdge)

	// account list + stats
	for a := range accSet {
		resp.Accounts = append(resp.Accounts, a)
	}
	resp.Stats["resources"] = len(rows)
	resp.Stats["nodes"] = len(resp.Elements.Nodes)
	resp.Stats["edges"] = len(resp.Elements.Edges)
	resp.Stats["internet_exposed"] = exposed
	resp.Stats["attack_paths"] = len(resp.Paths)
	for t, c := range typeCount {
		resp.Stats["type_"+t] = c
	}

	if len(resp.Elements.Nodes) > topoNodeCap {
		resp.Elements.Nodes = resp.Elements.Nodes[:topoNodeCap]
		resp.Truncated = true
		// keep the payload internally consistent: drop edges/paths that reference culled nodes.
		alive := make(map[string]bool, len(resp.Elements.Nodes))
		for _, n := range resp.Elements.Nodes {
			alive[n.Data.ID] = true
		}
		keptEdges := resp.Elements.Edges[:0]
		for _, e := range resp.Elements.Edges {
			if alive[e.Data.Source] && alive[e.Data.Target] {
				keptEdges = append(keptEdges, e)
			}
		}
		resp.Elements.Edges = keptEdges
		keptPaths := resp.Paths[:0]
		for _, p := range resp.Paths {
			ok := true
			for _, id := range p.Nodes {
				if id != "internet" && !alive[id] {
					ok = false
					break
				}
			}
			if ok {
				keptPaths = append(keptPaths, p)
			}
		}
		resp.Paths = keptPaths
		resp.Stats["attack_paths"] = len(resp.Paths)
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// buildTopoAttackPaths derives two kinds of Internet → sensitive-store chains:
//   - VERIFIED direct exposure: the target itself sits behind a security group with a real
//     ingress rule open to 0.0.0.0/0 — sourced from actual `aws_vpc_security_group_rule`
//     data, not an assumption. Always critical (a directly internet-exposed data store is
//     never merely "high").
//   - HEURISTIC lateral hops: Internet → exposed compute/LB → sensitive store, inferred from
//     same-VPC / shared-SG co-location, since SG-to-SG reference-rule data isn't captured by
//     the scanner yet. Severity depends on the target's own encryption/IOC state.
//
// Candidates are bucketed by VPC and security group (avoids O(n²)), then sorted
// deterministically (verified first, then critical, then by id) before the cap — so
// identical data yields identical output and the worst paths always survive truncation.
func buildTopoAttackPaths(
	rowByID map[string]topoRawResource,
	sgIDsByID map[string][]string,
	sgIngressOpen map[string][]sgIngressRule,
	exposureEdge map[string]string,
	addEdge func(src, tgt, typ, label string) string,
) []TopoAttackPath {
	const maxPaths = 60

	verifiedPortsFor := func(id string) []string {
		var out []string
		for _, sg := range sgIDsByID[id] {
			for _, ir := range sgIngressOpen[sg] {
				out = append(out, ir.label())
			}
		}
		return dedupeStrings(out)
	}
	// exposed also counts a resource whose SG has a real internet-open ingress rule, not just
	// the coarse public_ip/open_ingress flags — otherwise a verified-exposed EC2 with no
	// recorded public IP would wrongly generate zero lateral attack paths (false negative).
	isExposed := func(id string, r topoRawResource) bool {
		return r.publicIP != "" || r.publicBucket || r.openIngress || len(verifiedPortsFor(id)) > 0
	}

	// precompute each node's SG set once; bucket sensitive targets by VPC and by SG.
	sgSet := map[string]map[string]bool{}
	for id, list := range sgIDsByID {
		s := map[string]bool{}
		for _, x := range list {
			s[x] = true
		}
		sgSet[id] = s
	}
	targetsByVPC := map[string][]string{}
	targetsBySG := map[string][]string{}
	var targets []string
	for id, r := range rowByID {
		tt := topoType(r.ntype)
		if tt != "rds" && tt != "storage" {
			continue
		}
		targets = append(targets, id)
		if r.vpcID != "" {
			targetsByVPC[r.vpcID] = append(targetsByVPC[r.vpcID], id)
		}
		for x := range sgSet[id] {
			targetsBySG[x] = append(targetsBySG[x], id)
		}
	}

	type cand struct {
		eid, tid, sev, reason, confidence string
		critical                          bool
	}
	cands := []cand{}
	seen := map[string]bool{}

	// pass 1 — VERIFIED: targets directly reachable from the internet via a real SG rule.
	sort.Strings(targets)
	for _, tid := range targets {
		ports := verifiedPortsFor(tid)
		if len(ports) == 0 {
			continue
		}
		t := rowByID[tid]
		tt := topoType(t.ntype)
		flags := []string{}
		if !t.encrypted {
			flags = append(flags, "unencrypted")
		}
		if t.ioc {
			flags = append(flags, "malware IOC")
		}
		reason := tt + " '" + t.name + "' is directly reachable from the internet via " + strings.Join(ports, "; ")
		if len(flags) > 0 {
			reason += " (" + strings.Join(flags, ", ") + ")"
		}
		seen["internet>"+tid] = true
		cands = append(cands, cand{eid: "internet", tid: tid, sev: "critical", confidence: "verified", reason: reason, critical: true})
	}

	// pass 2 — HEURISTIC: lateral hop from an exposed compute/LB to a co-located store.
	var exposedIDs []string
	for eid, e := range rowByID {
		et := topoType(e.ntype)
		if (et == "ec2" || et == "elb") && isExposed(eid, e) {
			exposedIDs = append(exposedIDs, eid)
		}
	}
	sort.Strings(exposedIDs)
	for _, eid := range exposedIDs {
		e := rowByID[eid]
		et := topoType(e.ntype)
		// candidate targets: same-VPC ∪ shares-a-SG (deduped)
		candSet := map[string]bool{}
		if e.vpcID != "" {
			for _, t := range targetsByVPC[e.vpcID] {
				candSet[t] = true
			}
		}
		for x := range sgSet[eid] {
			for _, t := range targetsBySG[x] {
				candSet[t] = true
			}
		}
		var tids []string
		for tid := range candSet {
			tids = append(tids, tid)
		}
		sort.Strings(tids)
		for _, tid := range tids {
			if tid == eid || seen[eid+">"+tid] || seen["internet>"+tid] {
				continue // already covered by a verified direct path — don't duplicate
			}
			seen[eid+">"+tid] = true
			t := rowByID[tid]
			tt := topoType(t.ntype)

			shared := false
			for x := range sgSet[eid] {
				if sgSet[tid][x] {
					shared = true
					break
				}
			}
			sameVPC := e.vpcID != "" && e.vpcID == t.vpcID
			if !shared && !sameVPC {
				continue
			}

			sev, critical, flags := "high", false, []string{}
			if !t.encrypted {
				sev, critical = "critical", true
				flags = append(flags, "unencrypted")
			}
			if t.ioc {
				sev, critical = "critical", true
				flags = append(flags, "malware IOC")
			}
			via := "same VPC"
			if shared {
				via = "shared security group"
			}
			reason := "Internet-exposed " + et + " '" + e.name + "' can reach " + tt + " '" + t.name + "' via " + via
			if len(flags) > 0 {
				reason += " (" + strings.Join(flags, ", ") + ")"
			}
			cands = append(cands, cand{eid: eid, tid: tid, sev: sev, confidence: "heuristic", reason: reason, critical: critical})
		}
	}

	// deterministic order: verified first, then critical, then by (eid, tid).
	sort.Slice(cands, func(i, j int) bool {
		vi, vj := cands[i].confidence == "verified", cands[j].confidence == "verified"
		if vi != vj {
			return vi
		}
		if cands[i].critical != cands[j].critical {
			return cands[i].critical
		}
		if cands[i].eid != cands[j].eid {
			return cands[i].eid < cands[j].eid
		}
		return cands[i].tid < cands[j].tid
	})
	if len(cands) > maxPaths {
		cands = cands[:maxPaths]
	}

	paths := make([]TopoAttackPath, 0, len(cands))
	for i, c := range cands {
		edges := []string{}
		var nodes []string
		if c.eid == "internet" {
			nodes = []string{"internet", c.tid}
			if ex := exposureEdge[c.tid]; ex != "" {
				edges = append(edges, ex)
			}
		} else {
			nodes = []string{"internet", c.eid, c.tid}
			lateral := addEdge(c.eid, c.tid, "attack", "reachable")
			if ex := exposureEdge[c.eid]; ex != "" {
				edges = append(edges, ex)
			}
			if lateral != "" {
				edges = append(edges, lateral)
			}
		}
		paths = append(paths, TopoAttackPath{
			ID: "ap-" + toStrLen(i+1), Severity: c.sev, Confidence: c.confidence, Reason: c.reason,
			Nodes: nodes, Edges: edges,
		})
	}
	return paths
}

// dedupeStrings preserves order while removing repeats.
func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// recInt64Ptr reads an integer property, returning nil when absent (distinguishing "no
// port data" — common for allow-all rules — from a real port 0). Accepts both int64
// (native Neo4j Integer, e.g. from demo data written directly) and float64 (what a real
// CloudResource row becomes after CloudResource.ToMap()'s json.Marshal/Unmarshal round-trip
// through map[string]interface{}, which decodes all JSON numbers as float64) — reading only
// int64 would silently return nil for every real ingested port, since real data is float64.
func recInt64Ptr(rec *neo4j.Record, key string) *int64 {
	v, ok := rec.Get(key)
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case int64:
		return &t
	case float64:
		i := int64(t)
		return &i
	default:
		return nil
	}
}

// recToStr reads a property that may be a JSON string OR a native Neo4j list, returning a
// string safe to regex over. Avoids toString() in Cypher which errors on list values.
func recToStr(rec *neo4j.Record, key string) string {
	v, ok := rec.Get(key)
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

// extractSGIDs pulls distinct sg-… identifiers out of the two stringified-JSON fields.
func extractSGIDs(fields ...string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, f := range fields {
		if f == "" {
			continue
		}
		for _, m := range sgIDRe.FindAllString(f, -1) {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// toStrLen is a tiny int->string helper (avoids importing strconv just for edge ids).
func toStrLen(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
