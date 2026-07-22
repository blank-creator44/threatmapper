package handler

import (
	"encoding/json"
	"net/http"
	"regexp"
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
//   - Internet exposure is derived from `public_ip_address` / open-ingress / public bucket.
// Deep port-level reachability (SG rules) needs data the scanner doesn't persist — that
// is a future phase. This is the derivable "map" view.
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
	ID       string   `json:"id"`
	Severity string   `json:"severity"` // critical|high
	Reason   string   `json:"reason"`
	Nodes    []string `json:"nodes"` // ordered node ids (internet → hop → target)
	Edges    []string `json:"edges"` // edge ids along the path
}

// TopologyResponse is the Data-Flow page payload.
type TopologyResponse struct {
	Elements  TopoElements   `json:"elements"`
	Stats     map[string]int `json:"stats"`
	Accounts  []string       `json:"accounts"`
	Paths     []TopoAttackPath   `json:"paths"`
	Truncated bool           `json:"truncated"`
}

// topoType maps a raw node_type (== resource_id / steampipe table) to a canonical type.
// Order matters: security_group & subnet also contain "vpc", so test them first.
func topoType(nt string) string {
	t := strings.ToLower(nt)
	switch {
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
		       coalesce(toString(r.vpc_security_group_ids),'') AS sg_ids_raw,
		       coalesce(toString(r.security_groups),'') AS sgs_raw`, params)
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
		row := topoRawResource{
			id: recStr(rec, "id"), name: recStr(rec, "name"), ntype: recStr(rec, "ntype"),
			account: recStr(rec, "account"), region: recStr(rec, "region"),
			vpcID: recStr(rec, "vpc_id"), subnetID: recStr(rec, "subnet_id"),
			groupID: recStr(rec, "group_id"), resID: recStr(rec, "resource_id"),
			publicIP: recStr(rec, "public_ip"), privateIP: recStr(rec, "private_ip"),
			instType:    recStr(rec, "instance_type"),
			openIngress: oi, publicBucket: pb, ioc: ioc, encrypted: enc,
			sgIDsRaw: recStr(rec, "sg_ids_raw"), sgsRaw: recStr(rec, "sgs_raw"),
		}
		if row.id == "" {
			continue
		}
		rows = append(rows, row)
		if row.account != "" {
			accSet[row.account] = struct{}{}
		}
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

		// VPC & subnet become containers, not standalone resource nodes.
		if ct == "vpc" || ct == "subnet" {
			continue
		}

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
		sgIDsByID[row.id] = extractSGIDs(row.sgIDsRaw, row.sgsRaw)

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

		// internet exposure
		if public || row.openIngress {
			lbl := "public"
			if row.openIngress {
				lbl = "0.0.0.0/0"
			}
			exposureEdge[row.id] = addEdge(ensureInternet(), row.id, "exposure", lbl)
			exposed++
		}
	}

	// ---- derive attack paths: Internet → exposed compute/LB → sensitive store ----
	// Reachability heuristic (no packet-level SG-rule data): a lateral hop exists when the
	// exposed node and a data store share a security group, or sit in the same VPC.
	resp.Paths = buildTopoAttackPaths(rowByID, sgIDsByID, exposureEdge, addEdge)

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
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// buildTopoAttackPaths derives Internet → exposed compute/LB → sensitive-store chains and
// adds a red "attack" lateral edge for each. Severity is critical when the target is
// unencrypted / IOC-hit, else high. Capped to keep the map readable.
func buildTopoAttackPaths(
	rowByID map[string]topoRawResource,
	sgIDsByID map[string][]string,
	exposureEdge map[string]string,
	addEdge func(src, tgt, typ, label string) string,
) []TopoAttackPath {
	const maxPaths = 60
	paths := []TopoAttackPath{}
	seen := map[string]bool{}

	isExposed := func(r topoRawResource) bool {
		return r.publicIP != "" || r.publicBucket || r.openIngress
	}
	sharesSG := func(a, b string) bool {
		as := sgIDsByID[a]
		if len(as) == 0 {
			return false
		}
		set := map[string]bool{}
		for _, s := range as {
			set[s] = true
		}
		for _, s := range sgIDsByID[b] {
			if set[s] {
				return true
			}
		}
		return false
	}

	for eid, e := range rowByID {
		et := topoType(e.ntype)
		if (et != "ec2" && et != "elb") || !isExposed(e) {
			continue
		}
		for tid, t := range rowByID {
			if tid == eid {
				continue
			}
			tt := topoType(t.ntype)
			if tt != "rds" && tt != "storage" {
				continue
			}
			shared := sharesSG(eid, tid)
			sameVPC := e.vpcID != "" && e.vpcID == t.vpcID
			if !shared && !sameVPC {
				continue
			}
			key := eid + ">" + tid
			if seen[key] {
				continue
			}
			seen[key] = true

			sev := "high"
			flags := []string{}
			if !t.encrypted {
				sev = "critical"
				flags = append(flags, "unencrypted")
			}
			if t.ioc {
				sev = "critical"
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

			lateral := addEdge(eid, tid, "attack", "reachable")
			edges := []string{}
			if ex := exposureEdge[eid]; ex != "" {
				edges = append(edges, ex)
			}
			if lateral != "" {
				edges = append(edges, lateral)
			}
			paths = append(paths, TopoAttackPath{
				ID: "ap-" + toStrLen(len(paths)+1), Severity: sev, Reason: reason,
				Nodes: []string{"internet", eid, tid}, Edges: edges,
			})
			if len(paths) >= maxPaths {
				return paths
			}
		}
	}
	return paths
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
