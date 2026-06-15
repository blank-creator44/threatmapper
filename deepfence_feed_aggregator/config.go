package main

import (
	"fmt"
	"os"
)

// Config is the aggregator runtime configuration, sourced from env vars so it
// works both natively and inside the deepfence-feed-aggregator container.
type Config struct {
	VulnCheckToken string // VULNCHECK_API_TOKEN (optional; VulnCheck KEV skipped if empty)
	AbuseChKey     string // ABUSECH_AUTH_KEY (optional; abuse.ch malware-intel feed skipped if empty)

	R2Endpoint  string // R2_ENDPOINT host, e.g. <acct>.r2.cloudflarestorage.com (no scheme)
	R2AccessKey string // R2_ACCESS_KEY
	R2SecretKey string // R2_SECRET_KEY
	R2Bucket    string // R2_BUCKET, e.g. threat-intel

	// FeedVersion is the channel/version used in object paths + listing.json.
	// "latest" gives a rolling channel decoupled from the app build version.
	FeedVersion string // FEED_VERSION (default "latest")

	// PublicBaseURL is the public read URL the console will pull from
	// (e.g. https://pub-xxxx.r2.dev). Used only to render listing.json URLs.
	PublicBaseURL string // FEED_PUBLIC_BASE_URL (optional)
}

func loadConfig() (Config, error) {
	c := Config{
		VulnCheckToken: os.Getenv("VULNCHECK_API_TOKEN"),
		AbuseChKey:     os.Getenv("ABUSECH_AUTH_KEY"),
		R2Endpoint:     os.Getenv("R2_ENDPOINT"),
		R2AccessKey:    os.Getenv("R2_ACCESS_KEY"),
		R2SecretKey:    os.Getenv("R2_SECRET_KEY"),
		R2Bucket:       os.Getenv("R2_BUCKET"),
		FeedVersion:    os.Getenv("FEED_VERSION"),
		PublicBaseURL:  os.Getenv("FEED_PUBLIC_BASE_URL"),
	}
	if c.FeedVersion == "" {
		c.FeedVersion = "latest"
	}
	var missing []string
	if c.R2Endpoint == "" {
		missing = append(missing, "R2_ENDPOINT")
	}
	if c.R2AccessKey == "" {
		missing = append(missing, "R2_ACCESS_KEY")
	}
	if c.R2SecretKey == "" {
		missing = append(missing, "R2_SECRET_KEY")
	}
	if c.R2Bucket == "" {
		missing = append(missing, "R2_BUCKET")
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing required env: %v", missing)
	}
	return c, nil
}
