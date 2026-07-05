package handler

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// IaC (Infrastructure-as-Code) misconfiguration scanner. A self-contained Go
// rules engine — paste Terraform / CloudFormation / Kubernetes / Dockerfile
// content and get prioritized findings, no external scanner required. Findings
// can be promoted to the Remediation board like any other finding.

type iacRule struct {
	ID          string
	Title       string
	Severity    string // critical | high | medium | low
	Remediation string
	Types       []string // applicable types; empty = all
	re          *regexp.Regexp
}

// iacRules is a curated baseline ruleset across the four common IaC formats.
var iacRules = []iacRule{
	// --- generic / cross-format ---
	{"IAC-001", "Ingress open to the internet (0.0.0.0/0)", "high",
		"Restrict CIDR ranges to known networks; avoid 0.0.0.0/0 on ingress.", nil,
		regexp.MustCompile(`(?i)(0\.0\.0\.0/0|"::/0")`)},
	{"IAC-002", "Hardcoded secret / credential", "critical",
		"Move secrets to a secrets manager or variables; never commit them to IaC.", nil,
		regexp.MustCompile(`(?i)(password|secret|access[_-]?key|api[_-]?key|token)\s*[:=]\s*["'][^"'\s]{6,}["']`)},
	{"IAC-003", "Encryption disabled", "medium",
		"Enable encryption at rest (encrypted = true / SSE).", nil,
		regexp.MustCompile(`(?i)encrypt(ed|ion)?\s*[:=]\s*(false|"false"|disabled)`)},
	// --- terraform / cloudformation ---
	{"IAC-010", "Public-read/write ACL", "high",
		"Remove public ACLs; use bucket policies scoped to specific principals.", []string{"terraform", "cloudformation"},
		regexp.MustCompile(`(?i)(acl\s*[:=]\s*"?public-read(-write)?"?|"PublicRead(Write)?")`)},
	{"IAC-011", "Database publicly accessible", "high",
		"Set publicly_accessible = false; place databases in private subnets.", []string{"terraform", "cloudformation"},
		regexp.MustCompile(`(?i)publicly_accessible\s*[:=]\s*(true|"true")`)},
	{"IAC-012", "Security group allows SSH/RDP from anywhere", "critical",
		"Limit port 22/3389 ingress to bastion or VPN CIDRs.", []string{"terraform", "cloudformation"},
		regexp.MustCompile(`(?i)(from_port\s*[:=]\s*"?(22|3389)"?|"FromPort"\s*:\s*"?(22|3389)"?)`)},
	{"IAC-013", "IAM policy with wildcard action/resource", "high",
		"Scope IAM actions and resources; avoid Action:\"*\" / Resource:\"*\".", []string{"terraform", "cloudformation"},
		regexp.MustCompile(`(?i)("?(Action|Resource)"?\s*[:=]\s*"?\*"?|\[\s*"\*"\s*\])`)},
	{"IAC-014", "S3 public access block not enforced", "medium",
		"Enable block_public_acls / block_public_policy / restrict_public_buckets.", []string{"terraform", "cloudformation"},
		regexp.MustCompile(`(?i)(block_public_acls|block_public_policy|restrict_public_buckets)\s*[:=]\s*(false|"false")`)},
	// --- kubernetes ---
	{"IAC-020", "Privileged container", "critical",
		"Set securityContext.privileged: false.", []string{"kubernetes"},
		regexp.MustCompile(`(?i)privileged\s*:\s*true`)},
	{"IAC-021", "Privilege escalation allowed", "high",
		"Set allowPrivilegeEscalation: false.", []string{"kubernetes"},
		regexp.MustCompile(`(?i)allowPrivilegeEscalation\s*:\s*true`)},
	{"IAC-022", "Host namespace sharing (hostNetwork/PID/IPC)", "high",
		"Disable hostNetwork/hostPID/hostIPC unless strictly required.", []string{"kubernetes"},
		regexp.MustCompile(`(?i)host(Network|PID|IPC)\s*:\s*true`)},
	{"IAC-023", "Container may run as root", "medium",
		"Set runAsNonRoot: true and a non-zero runAsUser.", []string{"kubernetes"},
		regexp.MustCompile(`(?i)runAsNonRoot\s*:\s*false`)},
	{"IAC-024", "Dangerous Linux capability added", "high",
		"Drop ALL capabilities; add only the minimum required (avoid SYS_ADMIN/NET_ADMIN).", []string{"kubernetes"},
		regexp.MustCompile(`(?i)-\s*(SYS_ADMIN|NET_ADMIN|ALL)\b`)},
	// --- dockerfile ---
	{"IAC-030", "Base image uses :latest (or no) tag", "low",
		"Pin a specific, immutable image tag/digest.", []string{"dockerfile"},
		regexp.MustCompile(`(?im)^\s*FROM\s+\S+:latest\b`)},
	{"IAC-031", "Container runs as root", "medium",
		"Add a non-root USER instruction.", []string{"dockerfile"},
		regexp.MustCompile(`(?im)^\s*USER\s+root\b`)},
	{"IAC-032", "Remote content piped to shell", "high",
		"Avoid curl|wget piped to sh; verify and pin downloaded artifacts.", []string{"dockerfile"},
		regexp.MustCompile(`(?i)(curl|wget)[^\n]*\|\s*(sh|bash)`)},
	{"IAC-033", "Secret set via ENV/ARG", "high",
		"Do not bake secrets into image layers; use build secrets / runtime injection.", []string{"dockerfile"},
		regexp.MustCompile(`(?im)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|KEY)\w*\s*=`)},
}

// IaCScanRequest is the paste-and-scan payload.
type IaCScanRequest struct {
	Content string `json:"content" validate:"required" required:"true"`
	Type    string `json:"type"` // terraform|cloudformation|kubernetes|dockerfile|auto
}

// IaCFinding is one misconfiguration hit.
type IaCFinding struct {
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Line        int    `json:"line"`
	Snippet     string `json:"snippet"`
	Remediation string `json:"remediation"`
}

// IaCScanResponse is the scan result.
type IaCScanResponse struct {
	Type     string       `json:"type"`
	Critical int          `json:"critical"`
	High     int          `json:"high"`
	Medium   int          `json:"medium"`
	Low      int          `json:"low"`
	Findings []IaCFinding `json:"findings"`
}

func ruleApplies(r iacRule, t string) bool {
	if t == "" || t == "auto" || len(r.Types) == 0 {
		return true
	}
	for _, rt := range r.Types {
		if rt == t {
			return true
		}
	}
	return false
}

// lineAt returns the 1-based line number and trimmed line text for a byte offset.
func lineAt(content string, idx int) (int, string) {
	line := 1 + strings.Count(content[:idx], "\n")
	start := strings.LastIndex(content[:idx], "\n") + 1
	end := strings.IndexByte(content[idx:], '\n')
	if end < 0 {
		end = len(content)
	} else {
		end = idx + end
	}
	snippet := strings.TrimSpace(content[start:end])
	if len(snippet) > 160 {
		snippet = snippet[:160] + "…"
	}
	return line, snippet
}

// IaCScan runs the IaC rules engine over pasted content.
func (h *Handler) IaCScan(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req IaCScanRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}

	resp := IaCScanResponse{Type: req.Type, Findings: []IaCFinding{}}
	if resp.Type == "" {
		resp.Type = "auto"
	}

	for _, rule := range iacRules {
		if !ruleApplies(rule, req.Type) {
			continue
		}
		locs := rule.re.FindAllStringIndex(req.Content, 50)
		for _, loc := range locs {
			line, snippet := lineAt(req.Content, loc[0])
			resp.Findings = append(resp.Findings, IaCFinding{
				RuleID: rule.ID, Title: rule.Title, Severity: rule.Severity,
				Line: line, Snippet: snippet, Remediation: rule.Remediation,
			})
			switch rule.Severity {
			case "critical":
				resp.Critical++
			case "high":
				resp.High++
			case "medium":
				resp.Medium++
			default:
				resp.Low++
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
