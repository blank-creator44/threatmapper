package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// ThreatIntelFeed is one published feed source for the dashboard.
type ThreatIntelFeed struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Count       int    `json:"count"`
	Built       string `json:"built"`
	URL         string `json:"url"`
}

// ThreatIntelIOC is one malware indicator for display.
type ThreatIntelIOC struct {
	Value      string `json:"value"`
	Type       string `json:"type"`
	Malware    string `json:"malware"`
	Confidence int    `json:"confidence"`
	Source     string `json:"source"`
}

// ThreatIntelExploitCVE is one exploited CVE (KEV/EPSS-scored) for display.
type ThreatIntelExploitCVE struct {
	CVE             string  `json:"cve"`
	EPSS            float64 `json:"epss"`
	CISAKEV         bool    `json:"cisa_kev"`
	VulnCheckKEV    bool    `json:"vulncheck_kev"`
	KnownRansomware bool    `json:"known_ransomware"`
}

// ThreatIntelRecentCVE is one newly-published/updated CVE for display.
type ThreatIntelRecentCVE struct {
	CVE         string `json:"cve"`
	State       string `json:"state"`
	DateUpdated string `json:"date_updated"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// ThreatIntelFeedsResponse is the threat-intel page payload.
type ThreatIntelFeedsResponse struct {
	Configured  bool                   `json:"configured"`
	ListingURL  string                 `json:"listing_url"`
	Feeds       []ThreatIntelFeed       `json:"feeds"`
	ExploitCVEs []ThreatIntelExploitCVE `json:"exploit_cves"`
	MalwareIOCs []ThreatIntelIOC        `json:"malware_iocs"`
	RecentCVEs  []ThreatIntelRecentCVE  `json:"recent_cves"`
}

var feedSourceLabels = map[string]string{
	"exploit-intel": "CISA KEV + VulnCheck KEV + EPSS",
	"malware-intel": "abuse.ch (ThreatFox + MalwareBazaar)",
	"recent-cves":   "CVE Program (real-time delta)",
	"exploit-db":    "Exploit-DB (CVE-linked public exploits)",
}

func fetchFeedJSON(ctx context.Context, url string, out interface{}) error {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return io.EOF
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// GetThreatIntelFeeds fetches the self-hosted feed listing + feeds from the
// object store (server-side, avoiding browser CORS) for the Threat Intel page.
func (h *Handler) GetThreatIntelFeeds(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := ThreatIntelFeedsResponse{
		Feeds:       []ThreatIntelFeed{},
		ExploitCVEs: []ThreatIntelExploitCVE{},
		MalwareIOCs: []ThreatIntelIOC{},
		RecentCVEs:  []ThreatIntelRecentCVE{},
	}

	listingURL := os.Getenv("DEEPFENCE_EXPLOIT_INTEL_LISTING_URL")
	resp.ListingURL = listingURL
	if listingURL == "" {
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}
	resp.Configured = true

	var listing struct {
		Available map[string][]struct {
			Version string `json:"version"`
			Type    string `json:"type"`
			URL     string `json:"url"`
			Built   string `json:"built"`
		} `json:"available"`
	}
	if err := fetchFeedJSON(ctx, listingURL, &listing); err != nil {
		log.Warn().Msgf("threat-intel: failed to fetch listing: %v", err)
		_ = httpext.JSON(w, http.StatusOK, resp)
		return
	}

	for _, entries := range listing.Available {
		for _, e := range entries {
			feed := ThreatIntelFeed{
				Type: e.Type, Source: feedSourceLabels[e.Type], Built: e.Built, URL: e.URL,
			}
			switch e.Type {
			case "exploit-intel":
				var b struct {
					Count   int                     `json:"count"`
					Records []ThreatIntelExploitCVE `json:"records"`
				}
				if err := fetchFeedJSON(ctx, e.URL, &b); err == nil {
					feed.Count = b.Count
					resp.ExploitCVEs = append(resp.ExploitCVEs, b.Records...)
				}
			case "malware-intel":
				var b struct {
					IOCCount int              `json:"ioc_count"`
					IOCs     []ThreatIntelIOC `json:"iocs"`
				}
				if err := fetchFeedJSON(ctx, e.URL, &b); err == nil {
					feed.Count = b.IOCCount
					limit := len(b.IOCs)
					if limit > 1000 {
						limit = 1000
					}
					resp.MalwareIOCs = append(resp.MalwareIOCs, b.IOCs[:limit]...)
				}
			case "recent-cves":
				var b struct {
					Count int                    `json:"count"`
					CVEs  []ThreatIntelRecentCVE `json:"cves"`
				}
				if err := fetchFeedJSON(ctx, e.URL, &b); err == nil {
					feed.Count = b.Count
					limit := len(b.CVEs)
					if limit > 100 {
						limit = 100
					}
					resp.RecentCVEs = append(resp.RecentCVEs, b.CVEs[:limit]...)
				}
			}
			resp.Feeds = append(resp.Feeds, feed)
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
