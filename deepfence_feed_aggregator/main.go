// Command deepfence-feed-aggregator builds an enriched exploit-intelligence
// feed (CISA KEV ∪ VulnCheck KEV, EPSS-scored) and publishes it to an
// S3-compatible store (Cloudflare R2) for the console to pull.
//
// It is ADDITIVE: it does not touch the upstream Deepfence CDN. See
// docs/adr/0001-self-hosted-threat-intel-feed.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"sync"
	"time"
)

func main() {
	once := flag.Bool("once", false, "run a single aggregation cycle and exit")
	interval := flag.Duration("interval", 6*time.Hour, "poll interval when not --once")
	flag.Parse()

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if *once {
		if err := runCycle(context.Background(), cfg); err != nil {
			log.Fatalf("cycle failed: %v", err)
		}
		return
	}

	log.Printf("feed-aggregator started; interval=%s version=%s bucket=%s", *interval, cfg.FeedVersion, cfg.R2Bucket)
	for {
		if err := runCycle(context.Background(), cfg); err != nil {
			log.Printf("cycle error: %v", err)
		}
		time.Sleep(*interval)
	}
}

func runCycle(ctx context.Context, cfg Config) error {
	start := time.Now()
	log.Printf("cycle start")

	var (
		wg                       sync.WaitGroup
		cisa, vc                 map[string]bool
		epss                     map[string]epssScore
		errCISA, errEPSS, errVC  error
	)

	wg.Add(2)
	go func() { defer wg.Done(); cisa, errCISA = FetchCISAKEV(ctx) }()
	go func() { defer wg.Done(); epss, errEPSS = FetchEPSS(ctx) }()

	if cfg.VulnCheckToken != "" {
		wg.Add(1)
		go func() { defer wg.Done(); vc, errVC = FetchVulnCheckKEV(ctx, cfg.VulnCheckToken) }()
	}
	wg.Wait()

	// CISA + EPSS are required; VulnCheck is an optional enhancement.
	if errCISA != nil {
		return errCISA
	}
	if errEPSS != nil {
		return errEPSS
	}
	if errVC != nil {
		log.Printf("vulncheck warning (continuing without it): %v", errVC)
		vc = map[string]bool{}
	}
	log.Printf("fetched: cisa-kev=%d vulncheck-kev=%d epss=%d", len(cisa), len(vc), len(epss))

	records := Enrich(cisa, vc, epss)
	builtAt := time.Now().UTC()
	exploitBundle := IntelBundle{
		Type:      exploitIntelType,
		Version:   cfg.FeedVersion,
		CreatedAt: builtAt.Unix(),
		Count:     len(records),
		Records:   records,
	}

	mc, err := newR2Client(cfg)
	if err != nil {
		return err
	}

	var entries []Entry

	// exploit-intel feed (always)
	exploitRaw, err := json.Marshal(exploitBundle)
	if err != nil {
		return err
	}
	e, err := uploadFeed(ctx, mc, cfg, exploitIntelType, exploitRaw, builtAt)
	if err != nil {
		return err
	}
	entries = append(entries, e)
	log.Printf("published exploit-intel: %d records", len(records))

	// malware-intel feed (abuse.ch; optional)
	if cfg.AbuseChKey != "" {
		iocs, err := FetchThreatFoxIOCs(ctx, cfg.AbuseChKey, 3)
		if err != nil {
			log.Printf("threatfox warning (continuing): %v", err)
		}
		samples, err := FetchMalwareBazaarRecent(ctx, cfg.AbuseChKey)
		if err != nil {
			log.Printf("malwarebazaar warning (continuing): %v", err)
		}
		mb := MalwareIntelBundle{
			Type: malwareIntelType, Version: cfg.FeedVersion, CreatedAt: builtAt.Unix(),
			IOCCount: len(iocs), SampleCount: len(samples), IOCs: iocs, Samples: samples,
		}
		mbRaw, err := json.Marshal(mb)
		if err != nil {
			return err
		}
		me, err := uploadFeed(ctx, mc, cfg, malwareIntelType, mbRaw, builtAt)
		if err != nil {
			return err
		}
		entries = append(entries, me)
		log.Printf("published malware-intel: %d IOCs, %d samples", len(iocs), len(samples))
	}

	// recent-cves feed (near-real-time CVE Program delta; no key needed)
	recent, err := FetchRecentCVEs(ctx, 50)
	if err != nil {
		log.Printf("recent-cves warning (continuing): %v", err)
	} else {
		rb := RecentCVEBundle{
			Type: recentCVEsType, Version: cfg.FeedVersion, CreatedAt: builtAt.Unix(),
			Count: len(recent), CVEs: recent,
		}
		rbRaw, err := json.Marshal(rb)
		if err != nil {
			return err
		}
		re, err := uploadFeed(ctx, mc, cfg, recentCVEsType, rbRaw, builtAt)
		if err != nil {
			return err
		}
		entries = append(entries, re)
		log.Printf("published recent-cves: %d CVEs", len(recent))
	}

	// exploit-db feed (CVE-linked public exploits; no key needed)
	edb, err := FetchExploitDB(ctx)
	if err != nil {
		log.Printf("exploit-db warning (continuing): %v", err)
	} else {
		eb := ExploitDBBundle{
			Type: exploitDBType, Version: cfg.FeedVersion, CreatedAt: builtAt.Unix(),
			Count: len(edb), Entries: edb,
		}
		ebRaw, err := json.Marshal(eb)
		if err != nil {
			return err
		}
		ee, err := uploadFeed(ctx, mc, cfg, exploitDBType, ebRaw, builtAt)
		if err != nil {
			return err
		}
		entries = append(entries, ee)
		log.Printf("published exploit-db: %d CVE-linked exploits", len(edb))
	}

	if err := writeListing(ctx, mc, cfg, entries); err != nil {
		return err
	}
	log.Printf("cycle done: %d feeds published to r2://%s in %s",
		len(entries), cfg.R2Bucket, time.Since(start).Round(time.Second))
	return nil
}
