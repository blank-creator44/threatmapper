# ADR 0001 — Self-Hosted Threat-Intel & Posture Feed (additive, non-breaking)

- Status: Proposed
- Date: 2026-06-15
- Context owners: platform / threat-intel

## Context

Today all scanner definitions (vulnerability, secret, malware, posture) are downloaded by
`deepfence_worker` cron `FetchThreatIntel` (`@every 5h`, `cronscheduler/scheduler.go:326`) from a
**single public CDN** `https://artifacts.threatmapper.org/threat-intel`
(`deepfence_utils/threatintel/common.go:33`). The URL is built by `GetThreatIntelURL(type, version)`
and the version is pinned to the **worker build version** (`wutils.Version`, e.g. `2.5.8`,
`rules_fetcher.go:22`). Bundles are downloaded → uploaded to the console MinIO file server →
hash recorded in Neo4j/Postgres → agents/cloud-scanner pull (hash-gated) from the console.

Problems for our product:
1. Total dependency on Deepfence's CDN; we control neither freshness, coverage, nor cadence.
2. Feeds are effectively static per app-version (only change when Deepfence rebuilds).
3. No exploited-in-the-wild signal (KEV/EPSS/VulnCheck) — our differentiator.

## Decision

Build a **standalone Feed Aggregator service** that produces artifacts in **exactly the format the
existing pipeline already consumes**, hosted at our own object store, and point the console at it via
a **configurable base URL with fallback to the Deepfence CDN**. No change to their CDN, minimal,
additive change to the console.

### Integration point (the only console change)
Add an override, read where `ThreatIntelBaseURL` is used:
- `DEEPFENCE_THREAT_INTEL_BASE_URL` env (or a Settings row) → if set, `GetThreatIntelURL` uses it.
- Resolution order: **our feed → Deepfence CDN fallback** (never a single point of failure).
- Decouple version: support a rolling channel (e.g. `.../vulnerability/v6/vulnerability_latest.tar.gz`)
  so intel updates without an app upgrade. Keep `<version>` paths for compatibility.

This means scanners, agents, hash-gating, MinIO distribution, and the worker cron all stay unchanged.

### Aggregator architecture
```
  free sources ──▶ Connectors ──▶ Normalizer ──▶ Enricher ──▶ Packager ──▶ Object store ──▶ (console pulls)
  (per cadence)   (1 per source)  (→ schema)    (KEV/EPSS/   (tar.gz +     (S3/R2/MinIO)
                                                 VulnCheck)   listing.json)
```
- **Connector interface**: `Fetch() -> raw`, declares `licenseTier` + `cadence` + `type`.
- **Normalizer**: map each source into ThreatMapper bundle formats:
  - **Vulnerability**: do NOT hand-roll the Grype v6 DB. Run Anchore's open pipeline
    **`vunnel` + `grype-db`** (aggregates NVD + GitHub + OSV + distro feeds into the v6 schema the
    scanner already loads), then enrich.
  - **Secret**: `DeepfenceRule` set (SecretScanner format) — seed from gitleaks/trufflehog detector regexes.
  - **Malware**: YARA bundle (YaraHunter format) — signature-base + YARAhub + Elastic + ReversingLabs.
  - **Posture**: control catalog tar.gz (loaded to Neo4j `PostureControls{node_id:"latest"}`) +
    control logic from Prowler/Steampipe mods/ComplianceAsCode; allows our own custom control packs.
- **Enricher** (the moat): fuse **CISA KEV + VulnCheck KEV + EPSS** to re-score CVEs
  (`exploited_in_wild`, `epss`, `kev`) — this is the "toxic combination" signal, later fused with the
  CIEM identity graph + internet-reachability.
- **Packager**: builds `{type}_{version}.tar.gz` (+ `v6/` for vuln), writes `listing.json`
  (matches `Listing`/`Entry` in `common.go`), signs artifacts.

### License / trust tiers (enforced in the build)
- **Tier A — redistribute-safe** (public domain, Apache/BSD): NVD, CISA KEV, CVE List V5, EPSS,
  OSV, Trivy DB, ComplianceAsCode, Prowler, signature-base*(GPL→isolate)*. → may be bundled into shipped artifacts.
- **Tier B — derive-only** (CC-BY / abuse.ch / VulnCheck community / GPL): use for enrichment &
  scoring; **transform, do not redistribute raw**; attribute. A build-time gate blocks Tier-B raw
  content from shipped bundles.

## Consequences
- (+) Version-independent freshness, our own coverage, exploit-intel signal, no SPOF.
- (+) Zero change to scanners/agents; one small configurable console hook; their CDN untouched.
- (−) We now operate an aggregator + object store (cost, ops, legal review per source).
- (−) Maintaining the Grype-db pipeline + YARA/secret/posture packers is ongoing work.

## Phasing
1. **P1** — Aggregator skeleton + object store + `listing.json`; vuln DB via vunnel/grype-db; console base-URL override + fallback. (Proves the loop end-to-end.)
   - ✅ **DONE (2026-06-15)**: `deepfence_feed_aggregator/` Go service publishes an enriched
     **exploit-intel** feed (CISA KEV ∪ VulnCheck KEV, EPSS-scored) to Cloudflare R2 + `listing.json`.
     Verified: 4,962 records (3,343 beyond CISA), 599 ransomware. Dockerized + `deepfence-feed-aggregator`
     compose service. **Remaining for P1**: console base-URL override + CDN fallback (needs R2 public
     read URL); grype-db full vuln DB is deferred to P3.
2. **P2** — KEV + EPSS + VulnCheck enrichment + re-scoring.
   - ✅ **DONE (2026-06-15)**: worker cron `CorrelateThreatIntel` (`@every 6h`,
     `deepfence_worker/cronjobs/threat_intel_correlate.go`) pulls the R2 feed via
     `DEEPFENCE_EXPLOIT_INTEL_LISTING_URL` and re-scores `Vulnerability` nodes
     (`exploited_in_wild`, `epss_score`, `epss_percentile`, `cisa_kev`, `vulncheck_kev`,
     `known_ransomware`). Verified end-to-end: enqueued task → fetched 4,962 records →
     re-scored the in-feed test CVE (CVE-2017-5638 → exploited+ransomware, epss 0.99999),
     left a non-feed CVE untouched. Worker rebuilt (trixie+yara overlay) + redeployed.
3. **P3** — Malware YARA + secret rule packs.
   - ✅ **DONE (2026-06-15) — distribution ownership**: ALL four feeds (vuln/secret/malware/posture)
     now served from our R2. Key finding: Deepfence's `{type}_v<ver>.tar.gz` is a STANDARD grype v6
     DB (no proprietary repackaging — `DownloadVulnerabilityDB` just relays + regenerates grype's
     own latest.json). Mirrored all 4 upstream files to R2; set `DEEPFENCE_THREAT_INTEL_BASE_URL`
     → R2 public URL. GOTCHA: `deepfence_worker/utils/version.go:18` prepends `v`, so paths must be
     `_v2.5.8.tar.gz`. Verified: worker downloads 177MB vuln DB + secret/malware/posture from R2,
     grype latest.json updates, checksum matches upstream, "Fetch threat intel done" no errors.
   - REMAINING (freshness): swap the R2 vuln source from the mirrored-2.5.8 file to Anchore's
     *latest* grype v6 DB (daily) — needs grype-schema-version validation against the bundled grype.
4. **P4** — Posture control packs (Prowler/SSG) + custom controls; artifact signing (cosign).
5. **P5** — Per-source observability, staleness alerts, license-compliance gate in CI.

## Decisions (resolved 2026-06-15)
- **Object store: Cloudflare R2** (S3-compatible, zero egress — ideal for a pull-heavy feed CDN).
- **Placement: new `deepfence-feed-aggregator` container** in `deployment-scripts/docker-compose.yml`.
- License isolation still enforced via the build-time Tier-A/Tier-B gate even though in-compose.

## Unified Risk Score (built 2026-06-15)
Materialized `df_risk_score` (0-100) on each exploit-intel-enriched `Vulnerability`,
computed in `computeUnifiedRiskScore` (worker `threat_intel_correlate.go`) after enrichment:
`(cvss/10)·30 + epss·25 + (kev?20) + (ransomware?10) + (internet_exposed?15) + (CIEM·0 hook)`.
Internet-exposure = existing graph reachability (`has_live_connection`, set by ComputeThreat via
the `in-the-internet` node). CIEM term weighted 0 until CloudIAMIdentity exists — bump weight then.
Surfaced in the vuln detail modal (top priority field) + `Vulnerability` API model. Verified:
exposed-critical=100, non-exposed-medium(same CVE)=70.

Console base-URL override shipped: `DEEPFENCE_THREAT_INTEL_BASE_URL` (common.go `threatIntelBaseURL()`),
empty=upstream default (safe). Enables pointing existing vuln/secret/malware/posture feeds at our
store once P3 produces them.

## Open questions
- Rolling `latest` vs pinned channels as default for our console.
- R2 public bucket + custom domain, or signed URLs minted by the aggregator?
