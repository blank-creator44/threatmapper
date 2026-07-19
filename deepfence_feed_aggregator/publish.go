package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// CVEIntel is one enriched exploit-intelligence record.
type CVEIntel struct {
	CVE             string   `json:"cve"`
	EPSS            float64  `json:"epss"`
	EPSSPercentile  float64  `json:"epss_percentile"`
	CISAKEV         bool     `json:"cisa_kev"`
	VulnCheckKEV    bool     `json:"vulncheck_kev"`
	KnownRansomware bool     `json:"known_ransomware"`
	ExploitedInWild bool     `json:"exploited_in_wild"`
	Sources         []string `json:"sources"`
}

// IntelBundle is the published artifact (our own format; consumed later by a
// console-side correlator that re-scores findings).
type IntelBundle struct {
	Type      string     `json:"type"`
	Version   string     `json:"version"`
	CreatedAt int64      `json:"created_at"`
	Count     int        `json:"count"`
	Records   []CVEIntel `json:"records"`
}

// Entry / Listing mirror deepfence_utils/threatintel/common.go so the console
// can consume the listing in the same shape it already understands.
type Entry struct {
	Built    time.Time `json:"built"`
	Version  string    `json:"version"`
	Type     string    `json:"type"`
	URL      string    `json:"url"`
	Checksum string    `json:"checksum"`
}

type Listing struct {
	Available map[string][]Entry `json:"available"`
}

const (
	exploitIntelType = "exploit-intel"
	malwareIntelType = "malware-intel"
	recentCVEsType   = "recent-cves"
	exploitDBType    = "exploit-db"
)

// ExploitDBEntry is one CVE-linked public exploit from Exploit-DB.
type ExploitDBEntry struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Platform    string   `json:"platform"`
	Date        string   `json:"date"`
	CVEs        []string `json:"cves,omitempty"`
}

// ExploitDBBundle is the Exploit-DB public-exploit feed (CVE-linked entries).
type ExploitDBBundle struct {
	Type      string           `json:"type"`
	Version   string           `json:"version"`
	CreatedAt int64            `json:"created_at"`
	Count     int              `json:"count"`
	Entries   []ExploitDBEntry `json:"entries"`
}

// RecentCVEBundle is the near-real-time newly-published/updated CVE feed.
type RecentCVEBundle struct {
	Type      string      `json:"type"`
	Version   string      `json:"version"`
	CreatedAt int64       `json:"created_at"`
	Count     int         `json:"count"`
	CVEs      []RecentCVE `json:"cves"`
}

// MalwareIntelBundle is the abuse.ch-derived malware/IOC feed.
type MalwareIntelBundle struct {
	Type        string          `json:"type"`
	Version     string          `json:"version"`
	CreatedAt   int64           `json:"created_at"`
	IOCCount    int             `json:"ioc_count"`
	SampleCount int             `json:"sample_count"`
	IOCs        []IOC           `json:"iocs"`
	Samples     []MalwareSample `json:"samples"`
}

// Enrich merges the sources into a deduplicated, scored record set.
// Universe = union of CISA KEV ∪ VulnCheck KEV (the "exploited" set); each is
// EPSS-scored. exploited_in_wild = in either KEV list.
func Enrich(cisa, vulncheck map[string]bool, epss map[string]epssScore) []CVEIntel {
	cves := make(map[string]struct{}, len(cisa)+len(vulncheck))
	for c := range cisa {
		cves[c] = struct{}{}
	}
	for c := range vulncheck {
		cves[c] = struct{}{}
	}

	out := make([]CVEIntel, 0, len(cves))
	for c := range cves {
		ransomC, inC := cisa[c]
		ransomV, inV := vulncheck[c]
		rec := CVEIntel{
			CVE:             c,
			CISAKEV:         inC,
			VulnCheckKEV:    inV,
			KnownRansomware: ransomC || ransomV,
			ExploitedInWild: true, // by construction (KEV union)
		}
		if s, ok := epss[c]; ok {
			rec.EPSS = s.Score
			rec.EPSSPercentile = s.Percentile
			rec.Sources = append(rec.Sources, "epss")
		}
		if inC {
			rec.Sources = append(rec.Sources, "cisa-kev")
		}
		if inV {
			rec.Sources = append(rec.Sources, "vulncheck-kev")
		}
		out = append(out, rec)
	}
	// stable, prioritized order: ransomware → epss desc → cve
	sort.Slice(out, func(i, j int) bool {
		if out[i].KnownRansomware != out[j].KnownRansomware {
			return out[i].KnownRansomware
		}
		if out[i].EPSS != out[j].EPSS {
			return out[i].EPSS > out[j].EPSS
		}
		return out[i].CVE < out[j].CVE
	})
	return out
}

func newR2Client(cfg Config) (*minio.Client, error) {
	return minio.New(cfg.R2Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.R2AccessKey, cfg.R2SecretKey, ""),
		Secure: true,
		Region: "auto",
	})
}

// uploadFeed uploads one feed's JSON to R2 and returns its listing Entry.
func uploadFeed(ctx context.Context, mc *minio.Client, cfg Config, feedType string, raw []byte, builtAt time.Time) (Entry, error) {
	sum := sha256.Sum256(raw)
	checksum := hex.EncodeToString(sum[:])
	objectKey := fmt.Sprintf("%s/%s_%s.json", feedType, feedType, cfg.FeedVersion)

	_, err := mc.PutObject(ctx, cfg.R2Bucket, objectKey, bytes.NewReader(raw), int64(len(raw)),
		minio.PutObjectOptions{ContentType: "application/json"})
	if err != nil {
		return Entry{}, fmt.Errorf("upload %s: %w", feedType, err)
	}
	base := strings.TrimRight(cfg.PublicBaseURL, "/")
	return Entry{
		Built:    builtAt,
		Version:  cfg.FeedVersion,
		Type:     feedType,
		URL:      base + "/" + objectKey,
		Checksum: checksum,
	}, nil
}

// writeListing writes a listing.json covering all published feed entries.
func writeListing(ctx context.Context, mc *minio.Client, cfg Config, entries []Entry) error {
	listing := Listing{Available: map[string][]Entry{cfg.FeedVersion: entries}}
	lraw, err := json.MarshalIndent(listing, "", "  ")
	if err != nil {
		return err
	}
	_, err = mc.PutObject(ctx, cfg.R2Bucket, "listing.json", bytes.NewReader(lraw), int64(len(lraw)),
		minio.PutObjectOptions{ContentType: "application/json"})
	if err != nil {
		return fmt.Errorf("upload listing: %w", err)
	}
	return nil
}
