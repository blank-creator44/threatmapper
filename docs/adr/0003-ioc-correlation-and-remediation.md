# ADR 0003 — Malware IOC Correlation & Remediation Workflow

- Status: Accepted (built)
- Date: 2026-06-28
- Related: ADR 0001 (self-hosted threat-intel feed; this consumes the `malware-intel` feed)

## Context
The self-hosted aggregator already publishes a `malware-intel` feed (abuse.ch ThreatFox IOCs
+ MalwareBazaar samples) and the Threat Intel page displays it, but nothing **correlated** it
against the customer's own estate — IOCs were informational only. Separately, findings had no
lifecycle: a vulnerability or misconfiguration was either present or not, with no way to mark
it triaged/assigned/accepted, and any state written onto a finding node would be wiped on the
next scan.

## Decision

### #2 — Malware IOC correlation (`malware_ioc_correlate` cron, `@every 6h`)
`CorrelateMalwareIOCs` pulls the `malware-intel` feed via the same listing URL the exploit
feed uses (`DEEPFENCE_EXPLOIT_INTEL_LISTING_URL`), keeps only IOCs that carry a usable IP
(ThreatFox `ip:port` / `ip` types — the bare IP is extracted), and matches them against:
- `CloudResource.public_ip_address` (cloud assets)
- `Node.public_ip` array membership (hosts)

A match materialises a `(:MalwareIOC{value,type,malware,confidence})` node and a
`(asset)-[:MATCHES_IOC]->(:MalwareIOC)` edge, and sets `asset.malware_ioc_match = true`.
**IOC nodes are only created on a real match**, so the graph never balloons with thousands of
unmatched indicators. Stale markers/edges are cleared at the start of every run so a removed
IOC or asset stops showing as matched. Domain/URL/hash IOCs remain in the feed for display but
are not correlated (no reliable join against cloud asset data today).

Surfaced via `POST /deepfence/lookup/malware-ioc-matches` → "Malware IOC Matches" page.

### #3 — Remediation workflow
Findings are tracked through a fix lifecycle by a separate `(:RemediationTask)` node **keyed
by the finding id**, deliberately *not* by writing state onto the finding node — so the task
survives the rescans that rewrite Vulnerability/Compliance/Malware nodes. Lifecycle states:
`open → in_progress → resolved | risk_accepted | wont_fix`. A task carries title, finding
type, severity, risk score, assignee, suggested fix and notes.

Endpoints (additive, under the existing `/lookup` group):
- `POST /deepfence/lookup/remediation/list` — tasks + per-status counts (board columns)
- `POST /deepfence/lookup/remediation/upsert` — create/update (frontend sends the full task)

Surfaced via the "Remediation" page (status counts + table with inline status change).

## Consequences
- Both features are **additive overlays** on the upstream Deepfence pipeline — no upstream
  files changed, consistent with ADR 0001/0002.
- Correlation depends on the aggregator publishing `malware-intel` and on assets having public
  IPs in the graph; with the current account (few public-IP assets) matches may be zero until
  the EC2 target lands. The shape is built and validated to compile/typecheck now; live data
  validates later.
- `RemediationTask` is the first piece of user-authored state in Neo4j; if this grows
  (comments, history, SLA) it may warrant moving to Postgres.
