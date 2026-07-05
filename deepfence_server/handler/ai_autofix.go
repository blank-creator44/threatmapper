package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// Remediation-as-Code (AI Auto-Fix) — generates the exact, copy-paste-ready
// remediation for any finding (Terraform + CLI + verification) using the
// configured BYO model. Closes the detect → fix loop.
// POST /deepfence/lookup/ai-autofix.

// AutoFixRequest describes the finding to remediate.
type AutoFixRequest struct {
	Title       string `json:"title" validate:"required" required:"true"`
	FindingType string `json:"finding_type"`
	Detail      string `json:"detail"`
}

// AutoFixResponse carries the generated remediation.
type AutoFixResponse struct {
	Fix    string `json:"fix"`
	Source string `json:"source"` // "ai" | "graph"
}

// GenerateRemediation produces a remediation for a finding via the GenAI model.
func (h *Handler) GenerateRemediation(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req AutoFixRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}

	prompt := "You are a cloud security remediation engineer. Produce a precise, copy-paste-ready " +
		"fix for this finding.\n\nFinding: " + req.Title + "\nType: " + req.FindingType +
		"\nDetails: " + req.Detail + "\n\nRespond with exactly three sections:\n" +
		"1) One-sentence explanation of the fix.\n" +
		"2) The remediation as code — Terraform preferred (in a ```hcl block), plus the equivalent " +
		"AWS CLI command(s) (in a ```bash block).\n" +
		"3) A one-line verification step. Keep it under 200 words and specific to the finding."

	resp := AutoFixResponse{Source: "ai"}
	fix, err := h.runGenAI(ctx, prompt)
	if err != nil || strings.TrimSpace(fix) == "" {
		if err != nil {
			log.Info().Msgf("ai-autofix: GenAI unavailable (%v); using template", err)
		}
		resp.Source = "graph"
		resp.Fix = autofixTemplate(req)
	} else {
		resp.Fix = fix
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// autofixTemplate is a deterministic fallback when no GenAI model is configured.
func autofixTemplate(req AutoFixRequest) string {
	t := strings.ToLower(req.Title + " " + req.FindingType + " " + req.Detail)
	switch {
	case strings.Contains(t, "public") && strings.Contains(t, "bucket"):
		return "Explanation: Block all public access on the S3 bucket and scope the policy.\n\n" +
			"```hcl\nresource \"aws_s3_bucket_public_access_block\" \"fix\" {\n  bucket                  = aws_s3_bucket.this.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\n```\n\n" +
			"```bash\naws s3api put-public-access-block --bucket <name> \\\n  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\n```\n\n" +
			"Verify: `aws s3api get-public-access-block --bucket <name>` shows all four true."
	case strings.Contains(t, "0.0.0.0/0") || strings.Contains(t, "ingress") || strings.Contains(t, "ssh") || strings.Contains(t, "rdp"):
		return "Explanation: Restrict the security-group ingress to known CIDRs instead of 0.0.0.0/0.\n\n" +
			"```hcl\ningress {\n  from_port   = 22\n  to_port     = 22\n  protocol    = \"tcp\"\n  cidr_blocks = [\"10.0.0.0/8\"] # bastion/VPN only\n}\n```\n\n" +
			"```bash\naws ec2 revoke-security-group-ingress --group-id <sg> --protocol tcp --port 22 --cidr 0.0.0.0/0\n```\n\n" +
			"Verify: the SG no longer lists 0.0.0.0/0 on sensitive ports."
	case strings.Contains(t, "encrypt"):
		return "Explanation: Enable encryption at rest.\n\n```hcl\nresource \"aws_ebs_encryption_by_default\" \"fix\" {\n  enabled = true\n}\n```\n\n" +
			"```bash\naws ec2 enable-ebs-encryption-by-default\n```\n\nVerify: `aws ec2 get-ebs-encryption-by-default` returns true."
	default:
		return "Explanation: Remediate \"" + req.Title + "\" per your baseline policy.\n\n" +
			"Configure a GenAI integration under Settings to get AI-generated, finding-specific " +
			"Terraform/CLI fixes here. General steps: identify the affected resource, apply the " +
			"least-privilege / hardened configuration, and re-scan to confirm the control passes."
	}
}
