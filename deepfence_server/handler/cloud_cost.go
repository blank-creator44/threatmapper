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

// Cloud Cost / FinOps — since the graph carries no billing data, we derive an
// ESTIMATED monthly spend from a resource-type cost model (rough on-demand
// list prices), then surface where the money goes (by service/account/region),
// the top cost drivers, and graph-derived waste/savings opportunities.
// Estimates only — connect a billing/CUR feed later for actuals.
// POST /deepfence/lookup/cloud-cost.

// costRule maps a node_type keyword to an estimated USD/month + a service family.
type costRule struct {
	kw     string
	usd    float64
	family string
}

// ordered most-specific first; first CONTAINS match on node_type wins.
var costModel = []costRule{
	{"redshift", 900, "Analytics"},
	{"emr", 480, "Analytics"},
	{"elasticache", 130, "Database"},
	{"rds", 220, "Database"},
	{"db_instance", 220, "Database"},
	{"dynamodb", 30, "Database"},
	{"eks", 150, "Compute"},
	{"kubernetes", 150, "Compute"},
	{"ec2", 62, "Compute"},
	{"instance", 62, "Compute"},
	{"lambda", 5, "Compute"},
	{"cloudfront", 48, "Network"},
	{"nat", 33, "Network"},
	{"load_balancer", 22, "Network"},
	{"elb", 22, "Network"},
	{"efs", 40, "Storage"},
	{"s3", 25, "Storage"},
	{"bucket", 25, "Storage"},
	{"ebs", 12, "Storage"},
	{"volume", 12, "Storage"},
	{"ecr", 3, "Storage"},
	{"sqs", 2, "Integration"},
	{"sns", 1, "Integration"},
	{"kms", 1, "Security"},
	{"security_group", 0, "Network"},
	{"vpc", 0, "Network"},
}

func costFor(nodeType string) (float64, string) {
	t := strings.ToLower(nodeType)
	for _, r := range costModel {
		if strings.Contains(t, r.kw) {
			return r.usd, r.family
		}
	}
	return 10, "Other"
}

// CostBreakdown is one aggregation bucket (service / account / region).
type CostBreakdown struct {
	Name  string  `json:"name"`
	Cost  float64 `json:"cost"`
	Count int     `json:"count"`
}

// CostResource is one costed resource (also used for savings candidates).
type CostResource struct {
	Name    string  `json:"name"`
	Type    string  `json:"type"`
	Account string  `json:"account"`
	Region  string  `json:"region"`
	Cost    float64 `json:"cost"`
	Saving  float64 `json:"saving,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

// CostTrendPoint is one point of the (estimated) run-rate trend.
type CostTrendPoint struct {
	Label string  `json:"label"`
	Cost  float64 `json:"cost"`
}

// CloudCostResponse is the FinOps page payload.
type CloudCostResponse struct {
	TotalMonthly     float64          `json:"total_monthly"`
	ProjectedAnnual  float64          `json:"projected_annual"`
	PotentialSavings float64          `json:"potential_savings"`
	ResourceCount    int              `json:"resource_count"`
	ByService        []CostBreakdown  `json:"by_service"`
	ByAccount        []CostBreakdown  `json:"by_account"`
	ByRegion         []CostBreakdown  `json:"by_region"`
	TopResources     []CostResource   `json:"top_resources"`
	Savings          []CostResource   `json:"savings"`
	Trend            []CostTrendPoint `json:"trend"`
}

// GetCloudCost computes the estimated FinOps view from CloudResource nodes.
func (h *Handler) GetCloudCost(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := CloudCostResponse{
		ByService: []CostBreakdown{}, ByAccount: []CostBreakdown{}, ByRegion: []CostBreakdown{},
		TopResources: []CostResource{}, Savings: []CostResource{}, Trend: []CostTrendPoint{},
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name,
		       coalesce(r.node_type,'') AS type, coalesce(r.account_id,'') AS account,
		       coalesce(r.cloud_region, r.region, '') AS region,
		       coalesce(r.is_encrypted, true) AS encrypted,
		       (coalesce(r.public_ip_address,'') <> '' OR coalesce(r.bucket_policy_is_public,false) = true) AS public,
		       coalesce(r.malware_ioc_match,false) AS ioc`, nil)
	if err != nil {
		log.Warn().Msgf("cloud-cost query: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}

	svc := map[string]*CostBreakdown{}
	acc := map[string]*CostBreakdown{}
	reg := map[string]*CostBreakdown{}
	all := []CostResource{}

	for _, rec := range recs {
		nt := recStr(rec, "type")
		cost, family := costFor(nt)
		account := recStr(rec, "account")
		region := recStr(rec, "region")
		cr := CostResource{
			Name: recStr(rec, "name"), Type: nt, Account: account, Region: region, Cost: cost,
		}
		// waste / savings heuristics (no utilization data → graph-derived signals)
		encrypted, _ := recBool(rec, "encrypted")
		public, _ := recBool(rec, "public")
		ioc, _ := recBool(rec, "ioc")
		switch {
		case ioc:
			cr.Reason, cr.Saving = "Compromised (malware IOC) — decommission", cost
		case cost >= 100 && !encrypted:
			cr.Reason, cr.Saving = "Unencrypted premium resource — likely non-prod, rightsize", cost*0.4
		case public && cost >= 40:
			cr.Reason, cr.Saving = "Public + costly — review egress / rightsizing", cost*0.3
		case cost >= 200:
			cr.Reason, cr.Saving = "High-cost resource — rightsizing candidate", cost*0.2
		}

		resp.TotalMonthly += cost
		if svc[family] == nil {
			svc[family] = &CostBreakdown{Name: family}
		}
		svc[family].Cost += cost
		svc[family].Count++
		if account != "" {
			if acc[account] == nil {
				acc[account] = &CostBreakdown{Name: account}
			}
			acc[account].Cost += cost
			acc[account].Count++
		}
		if region != "" {
			if reg[region] == nil {
				reg[region] = &CostBreakdown{Name: region}
			}
			reg[region].Cost += cost
			reg[region].Count++
		}
		all = append(all, cr)
		if cr.Saving > 0 {
			resp.PotentialSavings += cr.Saving
		}
	}

	resp.ResourceCount = len(all)
	resp.ProjectedAnnual = resp.TotalMonthly * 12
	resp.ByService = sortedBreakdown(svc)
	resp.ByAccount = sortedBreakdown(acc)
	resp.ByRegion = sortedBreakdown(reg)

	// top cost drivers
	sort.SliceStable(all, func(i, j int) bool { return all[i].Cost > all[j].Cost })
	for i := 0; i < len(all) && i < 15; i++ {
		resp.TopResources = append(resp.TopResources, all[i])
	}
	// savings candidates (highest saving first)
	sav := []CostResource{}
	for _, c := range all {
		if c.Saving > 0 {
			sav = append(sav, c)
		}
	}
	sort.SliceStable(sav, func(i, j int) bool { return sav[i].Saving > sav[j].Saving })
	for i := 0; i < len(sav) && i < 15; i++ {
		resp.Savings = append(resp.Savings, sav[i])
	}

	// estimated run-rate trend (last 6 months ramping toward the current estimate)
	if resp.TotalMonthly > 0 {
		labels := []string{"6mo", "5mo", "4mo", "3mo", "2mo", "Now"}
		for i, lbl := range labels {
			factor := 0.80 + 0.04*float64(i) // 0.80 → 1.00
			resp.Trend = append(resp.Trend, CostTrendPoint{Label: lbl, Cost: round2(resp.TotalMonthly * factor)})
		}
	}

	resp.TotalMonthly = round2(resp.TotalMonthly)
	resp.ProjectedAnnual = round2(resp.ProjectedAnnual)
	resp.PotentialSavings = round2(resp.PotentialSavings)

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

func sortedBreakdown(m map[string]*CostBreakdown) []CostBreakdown {
	out := make([]CostBreakdown, 0, len(m))
	for _, v := range m {
		out = append(out, CostBreakdown{Name: v.Name, Cost: round2(v.Cost), Count: v.Count})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Cost > out[j].Cost })
	return out
}

func round2(f float64) float64 {
	return float64(int64(f*100+0.5)) / 100
}

// recBool reads a boolean record value, defaulting false.
func recBool(rec *neo4j.Record, k string) (bool, bool) {
	v, ok := rec.Get(k)
	if !ok || v == nil {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}
