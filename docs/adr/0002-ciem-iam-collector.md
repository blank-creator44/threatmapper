# ADR 0002 — CIEM: AWS IAM Collector & Identity Risk

- Status: Accepted (Phase 1 built)
- Date: 2026-06-15
- Related: ADR 0001 (unified risk score has a CIEM term, currently weight 0)

## Context
The cloud-scanner ingests IAM objects as `CloudResource` nodes, but the CE data is too
shallow for identity-aware attack paths: `access_level`/`privilege` are empty, and there
are no policy-attachment, assume-role-trust, or identity→workload edges. To do real CIEM we
need richer IAM data. Our scanner's AWS creds carry **SecurityAudit**, which can read all of
IAM (`iam:List*`/`iam:Get*`), so a dedicated collector is feasible.

## Decision
Build `deepfence_ciem_collector/` — a standalone Go service (like the feed aggregator) that
uses the AWS IAM APIs to pull users + roles, their attached/inline managed policies (with
documents), role trust policies, MFA devices and access keys; evaluates effective privilege;
scores identity risk/toxicity; and writes `CloudIAMIdentity` nodes + `CAN_ASSUME` trust edges
into Neo4j, linked to the account (`(:CloudNode)-[:HAS_IDENTITY]->(:CloudIAMIdentity)`).

### Privilege evaluation (`iam.go`)
- Managed + inline policy documents are URL-decoded and parsed; **admin** = a statement with
  `Effect=Allow`, `Action` contains `*`, `Resource` contains `*` (plus an `AdministratorAccess`
  ARN shortcut). **wildcard** = any `Action` containing `*`.
- Trust principals extracted from `AssumeRolePolicyDocument`; edges only created between
  identities known in-account (service/cross-account principals recorded, not edged).

### Risk score (0-100, `Identity.RiskScore`)
`admin 40 + (user with console/keys & no MFA 25) + old access key(>90d) 15 + directly-attached
policies 10 (CIS 1.15) + non-admin wildcard 10`. `toxic = is_admin OR score>=50`.

## Verified (2026-06-15, real account 647051992082)
7 identities (2 users, 5 roles). `deepfance-scanner` correctly scored **45** (no MFA + console
keys + directly-attached + wildcard); no false admins (its SecurityAudit/ReadOnlyAccess policies
are scoped). Nodes + account links written.

## Frontend (built 2026-06-15)
`POST /deepfence/lookup/cloud-iam-identities` (`handler/ciem.go`, lookup route group) returns
`{total, toxic, admin, identities[]}` ranked by `ciem_risk_score`. Dashboard page at
`/ciem` ("Identities" sidebar entry) — self-contained React page (plain fetch + tailwind),
summary cards + ranked table with risk colors and admin/wildcard/no-MFA/direct badges.
Verified live: 7 identities, deepfance-scanner top at 45.

## Consequences / next
- (+) Real identity privilege layer in the graph, queryable, scored.
- (−) No UI view yet; identity→workload→vuln linkage not built, so ADR-0001's CIEM score term
  stays 0 in practice until: (a) collect EC2 instance-profile→role associations, (b) link
  role→workload→`Vulnerability`, then (c) bump the CIEM weight in `computeUnifiedRiskScore`.
- Run: container on the console network with AWS creds + `CLOUD_ACCOUNT_ID`; writes to
  `deepfence-neo4j` (defaults baked). Phasing: P2 = instance-profile/workload linkage + activate
  score term; P3 = toxic-combination attack paths (internet-exposed workload → toxic identity).
