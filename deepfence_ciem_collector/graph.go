package main

import (
	"context"
	"fmt"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// WriteIdentities upserts CloudIAMIdentity nodes + CAN_ASSUME trust edges.
func WriteIdentities(ctx context.Context, uri, user, pass string, ids []Identity) (int, int, error) {
	driver, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(user, pass, ""))
	if err != nil {
		return 0, 0, err
	}
	defer driver.Close(ctx)

	session := driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	known := make(map[string]bool, len(ids))
	rows := make([]map[string]interface{}, 0, len(ids))
	toxicCount := 0
	for _, id := range ids {
		known[id.ARN] = true
		score, toxic := id.RiskScore()
		if toxic {
			toxicCount++
		}
		rows = append(rows, map[string]interface{}{
			"arn":               id.ARN,
			"name":              id.Name,
			"identity_type":     id.Type,
			"account_id":        id.AccountID,
			"is_admin":          id.IsAdmin,
			"has_wildcard":      id.HasWildcard,
			"mfa_enabled":       id.MFAEnabled,
			"directly_attached": id.DirectlyAttached,
			"old_access_key":    id.OldAccessKey,
			"attached_policies": id.AttachedPolicies,
			"inline_policies":   id.InlinePolicies,
			"ciem_risk_score":   score,
			"toxic":             toxic,
		})
	}

	// upsert nodes
	_, err = session.Run(ctx, `
		UNWIND $rows AS r
		MERGE (i:CloudIAMIdentity {arn: r.arn})
		SET i.node_id = r.arn,
			i.name = r.name,
			i.identity_type = r.identity_type,
			i.account_id = r.account_id,
			i.cloud_provider = 'aws',
			i.is_admin = r.is_admin,
			i.has_wildcard = r.has_wildcard,
			i.mfa_enabled = r.mfa_enabled,
			i.directly_attached = r.directly_attached,
			i.old_access_key = r.old_access_key,
			i.attached_policies = r.attached_policies,
			i.inline_policies = r.inline_policies,
			i.ciem_risk_score = r.ciem_risk_score,
			i.toxic = r.toxic,
			i.updated_at = TIMESTAMP()`,
		map[string]interface{}{"rows": rows})
	if err != nil {
		return 0, 0, fmt.Errorf("upsert identities: %w", err)
	}

	// trust edges: principal -[:CAN_ASSUME]-> role, only between known identities
	edges := make([]map[string]interface{}, 0)
	for _, id := range ids {
		if id.Type != "role" {
			continue
		}
		for _, principal := range id.TrustedBy {
			if known[principal] {
				edges = append(edges, map[string]interface{}{"src": principal, "dst": id.ARN})
			}
		}
	}
	if len(edges) > 0 {
		_, err = session.Run(ctx, `
			UNWIND $edges AS e
			MATCH (s:CloudIAMIdentity {arn: e.src})
			MATCH (d:CloudIAMIdentity {arn: e.dst})
			MERGE (s)-[:CAN_ASSUME]->(d)`,
			map[string]interface{}{"edges": edges})
		if err != nil {
			return 0, 0, fmt.Errorf("create trust edges: %w", err)
		}
	}

	// link identities to their account's CloudNode (if present)
	_, _ = session.Run(ctx, `
		UNWIND $rows AS r
		MATCH (i:CloudIAMIdentity {arn: r.arn})
		MATCH (c:CloudNode {node_id: 'cloud-node-aws-' + r.account_id})
		MERGE (c)-[:HAS_IDENTITY]->(i)`,
		map[string]interface{}{"rows": rows})

	return len(rows), toxicCount, nil
}
