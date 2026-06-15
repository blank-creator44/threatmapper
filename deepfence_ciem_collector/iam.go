package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// Identity is one collected IAM principal with its privilege analysis.
type Identity struct {
	ARN              string   `json:"arn"`
	Name             string   `json:"name"`
	Type             string   `json:"type"` // user | role
	AccountID        string   `json:"account_id"`
	IsAdmin          bool     `json:"is_admin"`
	HasWildcard      bool     `json:"has_wildcard"`
	AttachedPolicies []string `json:"attached_policies"`
	InlinePolicies   []string `json:"inline_policies"`
	DirectlyAttached bool     `json:"directly_attached"` // managed/inline attached straight to a user (CIS 1.15)
	MFAEnabled       bool     `json:"mfa_enabled"`
	HasConsole       bool     `json:"has_console_or_keys"`
	OldAccessKey     bool     `json:"old_access_key"`
	TrustedBy        []string `json:"trusted_by"` // principals that can assume (roles)
}

// policyDoc is the minimal IAM policy document shape we evaluate.
type policyDoc struct {
	Statement []struct {
		Effect   string      `json:"Effect"`
		Action   interface{} `json:"Action"`
		Resource interface{} `json:"Resource"`
	} `json:"Statement"`
}

func toStrSlice(v interface{}) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// evalDoc returns (isAdmin, hasWildcard) for a URL-encoded IAM policy document.
func evalDoc(encoded string) (bool, bool) {
	decoded, err := url.QueryUnescape(encoded)
	if err != nil {
		decoded = encoded
	}
	var doc policyDoc
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return false, false
	}
	admin, wildcard := false, false
	for _, st := range doc.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		actions := toStrSlice(st.Action)
		resources := toStrSlice(st.Resource)
		actionStar, resourceStar := false, false
		for _, a := range actions {
			if a == "*" {
				actionStar = true
			}
			if strings.Contains(a, "*") {
				wildcard = true
			}
		}
		for _, r := range resources {
			if r == "*" {
				resourceStar = true
			}
		}
		if actionStar && resourceStar {
			admin = true
		}
	}
	return admin, wildcard
}

// policyEvaluator caches managed-policy document evaluation by ARN.
type policyEvaluator struct {
	c     *iam.Client
	cache map[string][2]bool
}

func newPolicyEvaluator(c *iam.Client) *policyEvaluator {
	return &policyEvaluator{c: c, cache: map[string][2]bool{}}
}

func (pe *policyEvaluator) managed(ctx context.Context, arn string) (admin, wildcard bool) {
	if v, ok := pe.cache[arn]; ok {
		return v[0], v[1]
	}
	defer func() { pe.cache[arn] = [2]bool{admin, wildcard} }()
	// well-known AdministratorAccess shortcut
	if strings.HasSuffix(arn, "/AdministratorAccess") {
		return true, true
	}
	gp, err := pe.c.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil || gp.Policy == nil || gp.Policy.DefaultVersionId == nil {
		return false, false
	}
	gv, err := pe.c.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
		PolicyArn: aws.String(arn), VersionId: gp.Policy.DefaultVersionId})
	if err != nil || gv.PolicyVersion == nil || gv.PolicyVersion.Document == nil {
		return false, false
	}
	return evalDoc(*gv.PolicyVersion.Document)
}

// CollectIdentities pulls users + roles and analyzes their privilege.
func CollectIdentities(ctx context.Context, c *iam.Client, accountID string) ([]Identity, error) {
	pe := newPolicyEvaluator(c)
	var ids []Identity

	// ---- Users ----
	up := iam.NewListUsersPaginator(c, &iam.ListUsersInput{})
	for up.HasMorePages() {
		page, err := up.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range page.Users {
			id := Identity{
				ARN: aws.ToString(u.Arn), Name: aws.ToString(u.UserName),
				Type: "user", AccountID: accountID,
			}
			analyzeUser(ctx, c, pe, &id)
			ids = append(ids, id)
		}
	}

	// ---- Roles ----
	rp := iam.NewListRolesPaginator(c, &iam.ListRolesInput{})
	for rp.HasMorePages() {
		page, err := rp.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range page.Roles {
			id := Identity{
				ARN: aws.ToString(r.Arn), Name: aws.ToString(r.RoleName),
				Type: "role", AccountID: accountID,
			}
			analyzeRolePrivilege(ctx, c, pe, &id)
			id.TrustedBy = trustPrincipals(r.AssumeRolePolicyDocument)
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func analyzeUser(ctx context.Context, c *iam.Client, pe *policyEvaluator, id *Identity) {
	if att, err := c.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: &id.Name}); err == nil {
		for _, p := range att.AttachedPolicies {
			id.AttachedPolicies = append(id.AttachedPolicies, aws.ToString(p.PolicyName))
			id.DirectlyAttached = true
			a, w := pe.managed(ctx, aws.ToString(p.PolicyArn))
			id.IsAdmin = id.IsAdmin || a
			id.HasWildcard = id.HasWildcard || w
		}
	}
	if inl, err := c.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: &id.Name}); err == nil {
		for _, name := range inl.PolicyNames {
			id.InlinePolicies = append(id.InlinePolicies, name)
			id.DirectlyAttached = true
			if gp, err := c.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: &id.Name, PolicyName: aws.String(name)}); err == nil && gp.PolicyDocument != nil {
				a, w := evalDoc(*gp.PolicyDocument)
				id.IsAdmin = id.IsAdmin || a
				id.HasWildcard = id.HasWildcard || w
			}
		}
	}
	if mfa, err := c.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: &id.Name}); err == nil {
		id.MFAEnabled = len(mfa.MFADevices) > 0
	}
	if keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &id.Name}); err == nil {
		for _, k := range keys.AccessKeyMetadata {
			id.HasConsole = true
			if k.CreateDate != nil && time.Since(*k.CreateDate) > 90*24*time.Hour {
				id.OldAccessKey = true
			}
		}
	}
}

func analyzeRolePrivilege(ctx context.Context, c *iam.Client, pe *policyEvaluator, id *Identity) {
	if att, err := c.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: &id.Name}); err == nil {
		for _, p := range att.AttachedPolicies {
			id.AttachedPolicies = append(id.AttachedPolicies, aws.ToString(p.PolicyName))
			a, w := pe.managed(ctx, aws.ToString(p.PolicyArn))
			id.IsAdmin = id.IsAdmin || a
			id.HasWildcard = id.HasWildcard || w
		}
	}
	if inl, err := c.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: &id.Name}); err == nil {
		for _, name := range inl.PolicyNames {
			id.InlinePolicies = append(id.InlinePolicies, name)
			if gp, err := c.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: &id.Name, PolicyName: aws.String(name)}); err == nil && gp.PolicyDocument != nil {
				a, w := evalDoc(*gp.PolicyDocument)
				id.IsAdmin = id.IsAdmin || a
				id.HasWildcard = id.HasWildcard || w
			}
		}
	}
}

// trustPrincipals extracts AWS principals (ARNs) allowed to assume a role.
func trustPrincipals(encoded *string) []string {
	if encoded == nil {
		return nil
	}
	decoded, err := url.QueryUnescape(*encoded)
	if err != nil {
		decoded = *encoded
	}
	var doc struct {
		Statement []struct {
			Effect    string `json:"Effect"`
			Principal struct {
				AWS interface{} `json:"AWS"`
			} `json:"Principal"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return nil
	}
	var out []string
	for _, st := range doc.Statement {
		if strings.EqualFold(st.Effect, "Allow") {
			out = append(out, toStrSlice(st.Principal.AWS)...)
		}
	}
	return out
}

// RiskScore returns a 0-100 CIEM privilege/toxicity score + toxic flag.
func (id Identity) RiskScore() (int, bool) {
	score := 0
	if id.IsAdmin {
		score += 40
	}
	if id.Type == "user" && id.HasConsole && !id.MFAEnabled {
		score += 25
	}
	if id.OldAccessKey {
		score += 15
	}
	if id.DirectlyAttached { // CIS 1.15: users should get perms via groups, not direct
		score += 10
	}
	if id.HasWildcard && !id.IsAdmin {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	return score, id.IsAdmin || score >= 50
}

// allow referencing iamtypes to keep import if SDK shape changes
var _ = iamtypes.User{}
