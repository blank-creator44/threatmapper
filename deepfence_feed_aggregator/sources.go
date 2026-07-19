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

// ---- abuse.ch malware intel (Tier B: free w/ Auth-Key; derive-only) ----

const (
	threatFoxURL     = "https://threatfox-api.abuse.ch/api/v1/"
	malwareBazaarURL = "https://mb-api.abuse.ch/api/v1/"
)

// IOC is one indicator of compromise from ThreatFox.
type IOC struct {
	Value      string `json:"value"`
	Type       string `json:"type"`
	Malware    string `json:"malware"`
	Confidence int    `json:"confidence"`
	FirstSeen  string `json:"first_seen"`
	Source     string `json:"source"`
}

// MalwareSample is one recent malware sample from MalwareBazaar.
type MalwareSample struct {
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	FileType  string `json:"file_type"`
	FileName  string `json:"file_name"`
	FirstSeen string `json:"first_seen"`
}

func abuseChPost(ctx context.Context, url, authKey, body, contentType string) ([]byte, error) {
	client := &http.Client{Timeout: httpTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-Key", authKey)
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s: status %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// FetchThreatFoxIOCs returns recent IOCs (last `days`) from ThreatFox.
func FetchThreatFoxIOCs(ctx context.Context, authKey string, days int) ([]IOC, error) {
	body := fmt.Sprintf(`{"query":"get_iocs","days":%d}`, days)
	raw, err := abuseChPost(ctx, threatFoxURL, authKey, body, "application/json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			IOC             string `json:"ioc"`
			IOCType         string `json:"ioc_type"`
			MalwarePrint    string `json:"malware_printable"`
			ConfidenceLevel int    `json:"confidence_level"`
			FirstSeen       string `json:"first_seen"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make([]IOC, 0, len(resp.Data))
	for _, d := range resp.Data {
		out = append(out, IOC{
			Value: d.IOC, Type: d.IOCType, Malware: d.MalwarePrint,
			Confidence: d.ConfidenceLevel, FirstSeen: d.FirstSeen, Source: "threatfox",
		})
	}
	return out, nil
}

// ---- CVE List V5 delta (Tier A: CVE Program, public domain; near-real-time) ----

const cveListDeltaURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"

// Exploit-DB publishes a CSV index of all archived exploits; the `codes` column
// carries CVE references. We keep only CVE-linked entries so the feed is a
// bounded, cross-referenceable "which CVEs have a public exploit" map.
const exploitDBURL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"

func FetchExploitDB(ctx context.Context) ([]ExploitDBEntry, error) {
	raw, err := httpGet(ctx, exploitDBURL, nil)
	if err != nil {
		return nil, err
	}
	rd := csv.NewReader(bytes.NewReader(raw))
	rd.FieldsPerRecord = -1
	rows, err := rd.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("exploit-db: no rows")
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[strings.TrimSpace(h)] = i
	}
	col := func(r []string, k string) string {
		if j, ok := idx[k]; ok && j < len(r) {
			return r[j]
		}
		return ""
	}
	out := []ExploitDBEntry{}
	for _, r := range rows[1:] {
		var cves []string
		for _, tok := range strings.Split(col(r, "codes"), ";") {
			tok = strings.TrimSpace(tok)
			if strings.HasPrefix(tok, "CVE-") {
				cves = append(cves, tok)
			}
		}
		if len(cves) == 0 {
			continue // only CVE-linked exploits
		}
		out = append(out, ExploitDBEntry{
			ID: col(r, "id"), Description: col(r, "description"), Type: col(r, "type"),
			Platform: col(r, "platform"), Date: col(r, "date_published"), CVEs: cves,
		})
		if len(out) >= 25000 {
			break
		}
	}
	return out, nil
}

// RecentCVE is one newly-published or recently-updated CVE.
type RecentCVE struct {
	CVE         string `json:"cve"`
	State       string `json:"state"` // new | updated
	DateUpdated string `json:"date_updated"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Link        string `json:"link"`
}

// FetchRecentCVEs pulls the official CVE Program delta feed (CVEs published or
// modified in the last window) and enriches the newest ones with title/desc.
// This is the real-time edge — CVEs appear here before NVD/grype have them.
func FetchRecentCVEs(ctx context.Context, enrichLimit int) ([]RecentCVE, error) {
	raw, err := httpGet(ctx, cveListDeltaURL, nil)
	if err != nil {
		return nil, err
	}
	var delta struct {
		New []struct {
			CveID       string `json:"cveId"`
			GithubLink  string `json:"githubLink"`
			CveOrgLink  string `json:"cveOrgLink"`
			DateUpdated string `json:"dateUpdated"`
		} `json:"new"`
		Updated []struct {
			CveID       string `json:"cveId"`
			GithubLink  string `json:"githubLink"`
			CveOrgLink  string `json:"cveOrgLink"`
			DateUpdated string `json:"dateUpdated"`
		} `json:"updated"`
	}
	if err := json.Unmarshal(raw, &delta); err != nil {
		return nil, err
	}

	out := make([]RecentCVE, 0, len(delta.New)+len(delta.Updated))
	for _, e := range delta.New {
		out = append(out, RecentCVE{CVE: e.CveID, State: "new", DateUpdated: e.DateUpdated, Link: e.GithubLink})
	}
	for _, e := range delta.Updated {
		out = append(out, RecentCVE{CVE: e.CveID, State: "updated", DateUpdated: e.DateUpdated, Link: e.GithubLink})
	}

	// enrich the newest N with title + english description from the CVE v5 record
	for i := 0; i < len(out) && i < enrichLimit; i++ {
		if out[i].Link == "" {
			continue
		}
		title, desc := fetchCVEDetail(ctx, out[i].Link)
		out[i].Title = title
		out[i].Description = desc
	}
	return out, nil
}

func fetchCVEDetail(ctx context.Context, url string) (string, string) {
	raw, err := httpGet(ctx, url, nil)
	if err != nil {
		return "", ""
	}
	var rec struct {
		Containers struct {
			CNA struct {
				Title        string `json:"title"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
			} `json:"cna"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return "", ""
	}
	desc := ""
	for _, d := range rec.Containers.CNA.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			desc = d.Value
			break
		}
	}
	if len(desc) > 300 {
		desc = desc[:300] + "…"
	}
	return rec.Containers.CNA.Title, desc
}

// FetchMalwareBazaarRecent returns recent malware samples from MalwareBazaar.
func FetchMalwareBazaarRecent(ctx context.Context, authKey string) ([]MalwareSample, error) {
	raw, err := abuseChPost(ctx, malwareBazaarURL, authKey, "query=get_recent&selector=time",
		"application/x-www-form-urlencoded")
	if err != nil {
		return nil, err
	}
	var resp struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			SHA256    string `json:"sha256_hash"`
			Signature string `json:"signature"`
			FileType  string `json:"file_type"`
			FileName  string `json:"file_name"`
			FirstSeen string `json:"first_seen"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make([]MalwareSample, 0, len(resp.Data))
	for _, d := range resp.Data {
		out = append(out, MalwareSample{
			SHA256: d.SHA256, Signature: d.Signature, FileType: d.FileType,
			FileName: d.FileName, FirstSeen: d.FirstSeen,
		})
	}
	return out, nil
}
