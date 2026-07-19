package handler

import (
	"context"
	"net/http"
	"os"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// Threat-Intel Sources registry — the catalogue of every public data source
// Kyro9 draws vulnerability, exploit and threat intelligence from, with an
// honest per-source status:
//   live   — pulled directly by our feed aggregator (deepfence_feed_aggregator)
//   vulndb — flows in via the Grype v6 vulnerability DB (vunnel providers)
//   planned— catalogued, not yet wired
// POST /deepfence/lookup/threat-intel-sources.

// IntelSource is one upstream data source.
type IntelSource struct {
	Name   string `json:"name"`
	Status string `json:"status"` // live | vulndb | planned
	Auth   string `json:"auth"`   // none | key
	Tier   string `json:"tier"`   // A (redistribute-safe) | B (derive-only)
	Count  int    `json:"count,omitempty"`
	Note   string `json:"note,omitempty"`
}

// IntelSourceCategory groups sources for display.
type IntelSourceCategory struct {
	Name    string        `json:"name"`
	Sources []IntelSource `json:"sources"`
}

// ThreatIntelSourcesResponse is the sources-registry payload.
type ThreatIntelSourcesResponse struct {
	Categories []IntelSourceCategory `json:"categories"`
	Summary    struct {
		Total   int `json:"total"`
		Live    int `json:"live"`
		VulnDB  int `json:"vulndb"`
		Planned int `json:"planned"`
	} `json:"summary"`
}

func s(name, status, auth, tier, note string) IntelSource {
	return IntelSource{Name: name, Status: status, Auth: auth, Tier: tier, Note: note}
}

// intelSourceCatalog is the curated registry. Status reflects how each source
// actually reaches Kyro9 today (see file header).
func intelSourceCatalog() []IntelSourceCategory {
	return []IntelSourceCategory{
		{"Kyro9 live feeds (pulled directly)", []IntelSource{
			s("CISA KEV — Known Exploited Vulnerabilities", "live", "none", "A", "exploited-in-the-wild catalog"),
			s("VulnCheck KEV (NVD++)", "live", "key", "B", "KEV superset + exploit references"),
			s("EPSS — FIRST.org", "live", "none", "A", "exploit-probability scores"),
			s("abuse.ch ThreatFox", "live", "key", "B", "malware IOCs (C2 domains/IPs/hashes)"),
			s("abuse.ch MalwareBazaar", "live", "key", "B", "recent malware samples"),
			s("CVE Program (cvelistV5 delta)", "live", "none", "A", "near-real-time new/updated CVEs"),
			s("Exploit-DB", "live", "none", "A", "public exploit references"),
		}},
		{"Universal / Cross-Platform", []IntelSource{
			s("National Vulnerability Database (NVD)", "vulndb", "key", "A", "CVSS + CPE, via vuln DB"),
			s("VulnCheck NVD++", "live", "key", "B", ""),
			s("GitHub Security Advisories (GHSA)", "vulndb", "key", "A", ""),
			s("Open Source Vulnerabilities (OSV.dev)", "vulndb", "none", "A", "covers all language ecosystems"),
			s("OVAL", "vulndb", "none", "A", ""),
			s("Exploit Database", "live", "none", "A", ""),
			s("Packetstorm", "planned", "none", "B", ""),
		}},
		{"OS-Specific Advisories", []IntelSource{
			s("Ubuntu Security Tracker", "vulndb", "none", "A", ""),
			s("Debian Security Bug Tracker", "vulndb", "none", "A", ""),
			s("Red Hat Security Advisories", "vulndb", "none", "A", "Red Hat certified scanner feed"),
			s("Alpine secdb", "vulndb", "none", "A", ""),
			s("SUSE Security Tracker", "vulndb", "none", "A", ""),
			s("Amazon Linux (1, 2, 2023)", "vulndb", "none", "A", ""),
			s("Oracle Linux Security Tracker", "vulndb", "none", "A", ""),
			s("CBL-Mariner Vulnerability DB", "vulndb", "none", "A", ""),
			s("Wolfi Security Advisory DB", "vulndb", "none", "A", ""),
			s("Chainguard OpenVex Advisory", "vulndb", "none", "A", ""),
			s("AlmaLinux Security Advisories", "vulndb", "none", "A", "via OSV"),
			s("Rocky Linux Product Errata", "vulndb", "none", "A", "via OSV"),
			s("CentOS Announce", "vulndb", "none", "A", ""),
			s("Fedora Project Advisories", "vulndb", "none", "A", ""),
			s("Photon Security Advisory", "planned", "none", "A", ""),
			s("Alibaba Cloud Linux", "planned", "none", "A", ""),
			s("TuxCare / EchoHQ / Minimus / Seal / Root.io / Resolved", "planned", "none", "B", "commercial secdbs"),
		}},
		{"Language / Ecosystem", []IntelSource{
			s("Go Vulnerability Database", "vulndb", "none", "A", "via OSV"),
			s("RustSec Advisory Database", "vulndb", "none", "A", "via OSV"),
			s("Python Packaging Advisory (PyPA)", "vulndb", "none", "A", "via OSV"),
			s("RubySec Advisory Database", "vulndb", "none", "A", "via OSV"),
			s("Node.js Security WG (npm)", "vulndb", "none", "A", "via OSV / GHSA"),
			s("PHP Security Advisories", "vulndb", "none", "A", "via OSV"),
			s("WordPress Vulnerability Database", "planned", "none", "B", ""),
			s("SafetyCLI", "planned", "key", "B", "commercial"),
		}},
		{"Cloud / Platform-Specific", []IntelSource{
			s("Kubernetes advisories (AKS/GKE/EKS)", "vulndb", "none", "A", ""),
			s("Microsoft Security Response Center (MSRC)", "vulndb", "key", "A", "via NVD"),
			s("Apple Security Updates", "vulndb", "none", "A", "via NVD"),
			s("VMware Security Advisory", "vulndb", "none", "A", "via NVD"),
			s("VMware ESXi VIB Release Notes", "planned", "none", "A", ""),
			s("Container-Optimized OS Release Notes", "planned", "none", "A", ""),
		}},
	}
}

// GetThreatIntelSources returns the source registry, overlaying live feed counts
// from the aggregator listing where available.
func (h *Handler) GetThreatIntelSources(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	cats := intelSourceCatalog()

	// best-effort: overlay live counts from the published feeds
	exploitCount, malwareCount, recentCount, edbCount := liveFeedCounts(ctx)
	countFor := map[string]int{
		"VulnCheck KEV (NVD++)":                      exploitCount,
		"CISA KEV — Known Exploited Vulnerabilities": exploitCount,
		"abuse.ch ThreatFox":                         malwareCount,
		"CVE Program (cvelistV5 delta)":              recentCount,
		"Exploit-DB":                                 edbCount,
		"Exploit Database":                           edbCount,
	}
	resp := ThreatIntelSourcesResponse{Categories: cats}
	for ci := range resp.Categories {
		for si := range resp.Categories[ci].Sources {
			src := &resp.Categories[ci].Sources[si]
			if c, ok := countFor[src.Name]; ok && c > 0 {
				src.Count = c
			}
			resp.Summary.Total++
			switch src.Status {
			case "live":
				resp.Summary.Live++
			case "vulndb":
				resp.Summary.VulnDB++
			default:
				resp.Summary.Planned++
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// liveFeedCounts fetches the aggregator listing + feed counts (best-effort).
func liveFeedCounts(ctx context.Context) (exploit, malware, recent, exploitdb int) {
	listingURL := os.Getenv("DEEPFENCE_EXPLOIT_INTEL_LISTING_URL")
	if listingURL == "" {
		return
	}
	var listing struct {
		Available map[string][]struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"available"`
	}
	if err := fetchFeedJSON(ctx, listingURL, &listing); err != nil {
		return
	}
	for _, entries := range listing.Available {
		for _, e := range entries {
			switch e.Type {
			case "exploit-intel":
				var b struct {
					Count int `json:"count"`
				}
				if fetchFeedJSON(ctx, e.URL, &b) == nil {
					exploit = b.Count
				}
			case "malware-intel":
				var b struct {
					IOCCount int `json:"ioc_count"`
				}
				if fetchFeedJSON(ctx, e.URL, &b) == nil {
					malware = b.IOCCount
				}
			case "recent-cves":
				var b struct {
					Count int `json:"count"`
				}
				if fetchFeedJSON(ctx, e.URL, &b) == nil {
					recent = b.Count
				}
			case "exploit-db":
				var b struct {
					Count int `json:"count"`
				}
				if fetchFeedJSON(ctx, e.URL, &b) == nil {
					exploitdb = b.Count
				}
			}
		}
	}
	return
}
