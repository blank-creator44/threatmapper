package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// LicenseTier marks whether a source's raw content may be redistributed in
// shipped artifacts (TierA) or only used to derive/enrich (TierB).
type LicenseTier string

const (
	TierARedistribute LicenseTier = "A-redistribute"
	TierBDeriveOnly   LicenseTier = "B-derive-only"
)

const httpTimeout = 120 * time.Second

func httpGet(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	client := &http.Client{Timeout: httpTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "threatmapper-feed-aggregator/0.1")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// ---- CISA KEV (Tier A: US-gov public domain) ----

const cisaKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type cisaKEV struct {
	Count           int `json:"count"`
	Vulnerabilities []struct {
		CveID                      string `json:"cveID"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// FetchCISAKEV returns map[CVE]ransomwareKnown.
func FetchCISAKEV(ctx context.Context) (map[string]bool, error) {
	body, err := httpGet(ctx, cisaKEVURL, nil)
	if err != nil {
		return nil, err
	}
	var k cisaKEV
	if err := json.Unmarshal(body, &k); err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(k.Vulnerabilities))
	for _, v := range k.Vulnerabilities {
		out[strings.ToUpper(v.CveID)] = strings.EqualFold(v.KnownRansomwareCampaignUse, "Known")
	}
	return out, nil
}

// ---- EPSS (Tier B: free, attribution; we only derive scores) ----

const epssURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

type epssScore struct {
	Score      float64
	Percentile float64
}

// FetchEPSS returns map[CVE]{score,percentile}. The CSV has a leading
// "#model_version,score_date" comment line, then a "cve,epss,percentile" header.
func FetchEPSS(ctx context.Context) (map[string]epssScore, error) {
	body, err := httpGet(ctx, epssURL, nil)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	out := make(map[string]epssScore, 300000)
	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	headerSeen := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if !headerSeen {
			headerSeen = true // skip "cve,epss,percentile"
			continue
		}
		rec, err := csv.NewReader(strings.NewReader(line)).Read()
		if err != nil || len(rec) < 3 {
			continue
		}
		score, _ := strconv.ParseFloat(rec[1], 64)
		pct, _ := strconv.ParseFloat(rec[2], 64)
		out[strings.ToUpper(rec[0])] = epssScore{Score: score, Percentile: pct}
	}
	return out, sc.Err()
}

// ---- VulnCheck KEV (Tier B: community; derive-only). Bulk via backup endpoint. ----

const vulnCheckBackupURL = "https://api.vulncheck.com/v3/backup/vulncheck-kev"

type vcBackupResp struct {
	Data []struct {
		URL string `json:"url"`
	} `json:"data"`
}

// FetchVulnCheckKEV returns map[CVE]ransomwareKnown across the full dataset.
// The index endpoint is capped at 6 pages for community tier, so we use the
// backup endpoint which returns a signed URL to a zip of the whole dataset.
func FetchVulnCheckKEV(ctx context.Context, token string) (map[string]bool, error) {
	meta, err := httpGet(ctx, vulnCheckBackupURL, map[string]string{
		"Authorization": "Bearer " + token,
	})
	if err != nil {
		return nil, err
	}
	var br vcBackupResp
	if err := json.Unmarshal(meta, &br); err != nil {
		return nil, err
	}
	if len(br.Data) == 0 || br.Data[0].URL == "" {
		return nil, fmt.Errorf("vulncheck backup: no download url")
	}
	zipBytes, err := httpGet(ctx, br.Data[0].URL, nil)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, 5000)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		// each file is an array of KEV records
		var recs []struct {
			CVE                        []string `json:"cve"`
			KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
		}
		if err := json.Unmarshal(data, &recs); err != nil {
			continue // skip non-array json files in the bundle
		}
		for _, r := range recs {
			ransom := strings.EqualFold(r.KnownRansomwareCampaignUse, "Known")
			for _, c := range r.CVE {
				out[strings.ToUpper(c)] = ransom
			}
		}
	}
	return out, nil
}
