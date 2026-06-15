package cronjobs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	"github.com/hibiken/asynq"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// exploitIntelListingEnv points at the self-hosted feed's listing.json
// (e.g. https://pub-xxxx.r2.dev/listing.json). Empty = correlation disabled.
const exploitIntelListingEnv = "DEEPFENCE_EXPLOIT_INTEL_LISTING_URL"

const exploitIntelType = "exploit-intel"

type exploitIntelEntry struct {
	Version string `json:"version"`
	Type    string `json:"type"`
	URL     string `json:"url"`
}

type exploitIntelListing struct {
	Available map[string][]exploitIntelEntry `json:"available"`
}

type cveIntel struct {
	CVE             string  `json:"cve"`
	EPSS            float64 `json:"epss"`
	EPSSPercentile  float64 `json:"epss_percentile"`
	CISAKEV         bool    `json:"cisa_kev"`
	VulnCheckKEV    bool    `json:"vulncheck_kev"`
	KnownRansomware bool    `json:"known_ransomware"`
	ExploitedInWild bool    `json:"exploited_in_wild"`
}

type intelBundle struct {
	Count   int        `json:"count"`
	Records []cveIntel `json:"records"`
}

func fetchJSON(ctx context.Context, url string, out interface{}) error {
	client := &http.Client{Timeout: 120 * time.Second}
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
		return fmt.Errorf("GET %s: status %s", url, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// CorrelateThreatIntel pulls the self-hosted exploit-intel feed and re-scores
// existing Vulnerability findings in place (no rescan). Additive to the
// upstream Deepfence pipeline. See docs/adr/0001-self-hosted-threat-intel-feed.md.
func CorrelateThreatIntel(ctx context.Context, task *asynq.Task) error {
	log := log.WithCtx(ctx)

	listingURL := os.Getenv(exploitIntelListingEnv)
	if listingURL == "" {
		log.Info().Msgf("%s not set; skipping exploit-intel correlation", exploitIntelListingEnv)
		return nil
	}
	log.Info().Msg("exploit-intel correlation: start")
	defer log.Info().Msg("exploit-intel correlation: done")

	var listing exploitIntelListing
	if err := fetchJSON(ctx, listingURL, &listing); err != nil {
		log.Error().Err(err).Msg("failed to fetch exploit-intel listing")
		return err
	}

	var bundleURL string
	for _, entries := range listing.Available {
		for _, e := range entries {
			if e.Type == exploitIntelType {
				bundleURL = e.URL
				break
			}
		}
		if bundleURL != "" {
			break
		}
	}
	if bundleURL == "" {
		log.Warn().Msg("no exploit-intel entry found in listing")
		return nil
	}

	var bundle intelBundle
	if err := fetchJSON(ctx, bundleURL, &bundle); err != nil {
		log.Error().Err(err).Msg("failed to fetch exploit-intel bundle")
		return err
	}
	log.Info().Msgf("exploit-intel: fetched %d records from %s", len(bundle.Records), bundleURL)

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		return err
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	recs := make([]map[string]interface{}, 0, len(bundle.Records))
	for _, r := range bundle.Records {
		recs = append(recs, map[string]interface{}{
			"cve":      r.CVE,
			"epss":     r.EPSS,
			"epss_pct": r.EPSSPercentile,
			"cisa":     r.CISAKEV,
			"vc":       r.VulnCheckKEV,
			"ransom":   r.KnownRansomware,
		})
	}

	const batch = 1000
	var updated int64
	for i := 0; i < len(recs); i += batch {
		end := i + batch
		if end > len(recs) {
			end = len(recs)
		}
		res, err := session.Run(ctx, `
			UNWIND $records AS rec
			MATCH (v:Vulnerability{cve_id: rec.cve})
			SET v.exploited_in_wild = true,
				v.epss_score = rec.epss,
				v.epss_percentile = rec.epss_pct,
				v.cisa_kev = rec.cisa,
				v.vulncheck_kev = rec.vc,
				v.known_ransomware = rec.ransom,
				v.exploit_intel_updated_at = TIMESTAMP()
			RETURN count(v) AS updated`,
			map[string]interface{}{"records": recs[i:end]})
		if err != nil {
			return err
		}
		rec, err := res.Single(ctx)
		if err != nil {
			return err
		}
		if u, ok := rec.Get("updated"); ok {
			if n, ok := u.(int64); ok {
				updated += n
			}
		}
	}

	log.Info().Msgf("exploit-intel correlation: re-scored %d Vulnerability findings", updated)

	if err := computeUnifiedRiskScore(ctx, session); err != nil {
		log.Error().Err(err).Msg("failed to compute unified risk score")
		return err
	}
	return nil
}

// computeUnifiedRiskScore materializes a 0-100 df_risk_score on every
// exploit-intel-enriched Vulnerability, fusing base severity, exploit
// probability, known-exploited/ransomware signals, and internet exposure.
// The CIEM identity-privilege term is wired with weight 0 until CIEM lands
// (see docs/adr/0001) — bump its weight once CloudIAMIdentity is populated.
func computeUnifiedRiskScore(ctx context.Context, session neo4j.SessionWithContext) error {
	res, err := session.Run(ctx, `
		MATCH (v:Vulnerability)
		WHERE v.exploit_intel_updated_at IS NOT NULL
		WITH v,
			(coalesce(v.cve_cvss_score, 0.0) / 10.0) * 30.0 AS sev,
			coalesce(v.epss_score, 0.0) * 25.0 AS exploitProb,
			(CASE WHEN coalesce(v.cisa_kev, false) OR coalesce(v.vulncheck_kev, false) THEN 20.0 ELSE 0.0 END) AS kev,
			(CASE WHEN coalesce(v.known_ransomware, false) THEN 10.0 ELSE 0.0 END) AS ransom,
			(CASE WHEN coalesce(v.has_live_connection, false) THEN 15.0 ELSE 0.0 END) AS exposed,
			0.0 AS ciem
		SET v.df_risk_score = round(sev + exploitProb + kev + ransom + exposed + ciem)
		RETURN count(v) AS scored`,
		map[string]interface{}{})
	if err != nil {
		return err
	}
	rec, err := res.Single(ctx)
	if err != nil {
		return err
	}
	if s, ok := rec.Get("scored"); ok {
		l := log.WithCtx(ctx)
		l.Info().Msgf("unified risk score computed for %v findings", s)
	}
	return nil
}
