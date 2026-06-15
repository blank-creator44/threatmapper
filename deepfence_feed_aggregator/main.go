// Command deepfence-feed-aggregator builds an enriched exploit-intelligence
// feed (CISA KEV ∪ VulnCheck KEV, EPSS-scored) and publishes it to an
// S3-compatible store (Cloudflare R2) for the console to pull.
//
// It is ADDITIVE: it does not touch the upstream Deepfence CDN. See
// docs/adr/0001-self-hosted-threat-intel-feed.md.
package main

import (
	"context"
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
	bundle := IntelBundle{
		Type:      exploitIntelType,
		Version:   cfg.FeedVersion,
		CreatedAt: builtAt.Unix(),
		Count:     len(records),
		Records:   records,
	}

	key, checksum, err := PublishToR2(ctx, cfg, bundle, builtAt)
	if err != nil {
		return err
	}
	log.Printf("published %d records to r2://%s/%s sha256=%s in %s",
		len(records), cfg.R2Bucket, key, checksum[:12], time.Since(start).Round(time.Second))
	return nil
}
