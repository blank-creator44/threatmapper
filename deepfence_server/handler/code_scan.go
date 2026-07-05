package handler

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
)

// Code Security (SAST) — a self-contained Go static-analysis engine using
// Semgrep-style pattern rules. Paste source (or a unified diff) and get
// prioritized findings. The foundation for PR / CI scanning (diff mode scans
// only added lines). Findings promote to the Remediation board.

type codeRule struct {
	ID          string
	Title       string
	Severity    string
	Remediation string
	re          *regexp.Regexp
}

var codeRules = []codeRule{
	{"SAST-001", "Hardcoded secret / credential", "critical",
		"Load secrets from a secrets manager or environment, never source.",
		regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token)\s*[:=]\s*["'][^"'\s]{6,}["']`)},
	{"SAST-002", "Private key committed in source", "critical",
		"Remove the key, rotate it, and store keys outside the repo.",
		regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{"SAST-003", "Possible SQL injection (string-built query)", "high",
		"Use parameterized queries / prepared statements, not string concatenation.",
		regexp.MustCompile(`(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.*("\s*\+|\+\s*"|%s|\$\{|f")`)},
	{"SAST-004", "Command injection (shell with interpolation)", "high",
		"Avoid shell=True / string-built commands; pass args as a list.",
		regexp.MustCompile(`(?i)(os\.system|subprocess\.\w+\([^)]*shell\s*=\s*True|exec\.Command\("(sh|bash)"|child_process\.exec\()`)},
	{"SAST-005", "Dangerous eval/exec of dynamic input", "high",
		"Avoid eval/exec on untrusted input; use safe parsers.",
		regexp.MustCompile(`(?i)(\beval\s*\(|\bexec\s*\(|new Function\s*\()`)},
	{"SAST-006", "Weak hashing algorithm (MD5/SHA1)", "medium",
		"Use SHA-256+ for integrity and bcrypt/scrypt/argon2 for passwords.",
		regexp.MustCompile(`(?i)(md5|sha1)\s*\(`)},
	{"SAST-007", "Insecure deserialization", "high",
		"Use safe loaders (yaml.safe_load, JSON); never unpickle untrusted data.",
		regexp.MustCompile(`(?i)(pickle\.loads|yaml\.load\s*\(|unserialize\()`)},
	{"SAST-008", "TLS certificate verification disabled", "high",
		"Never disable certificate verification in production.",
		regexp.MustCompile(`(?i)(verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false)`)},
	{"SAST-009", "Insecure randomness for security use", "medium",
		"Use a cryptographically secure RNG (crypto/rand, secrets module).",
		regexp.MustCompile(`(?i)(math/rand|Math\.random\(\)|random\.random\()`)},
	{"SAST-010", "Wildcard CORS origin", "medium",
		"Restrict Access-Control-Allow-Origin to trusted domains.",
		regexp.MustCompile(`(?i)Access-Control-Allow-Origin["'\s:=]+\*`)},
	{"SAST-011", "Debug mode enabled", "low",
		"Disable debug mode in production builds.",
		regexp.MustCompile(`(?i)(DEBUG\s*=\s*True|app\.debug\s*=\s*true|debug:\s*true)`)},
	{"SAST-012", "Use of HTTP (cleartext) URL", "low",
		"Use HTTPS for all external endpoints.",
		regexp.MustCompile(`(?i)http://[a-z][a-z0-9.-]*\.[a-z]{2,}`)},
}

// CodeScanRequest is the paste-and-scan payload. DiffOnly scans only added (+) lines.
type CodeScanRequest struct {
	Content  string `json:"content" validate:"required" required:"true"`
	Language string `json:"language"`
	DiffOnly bool   `json:"diff_only"`
}

// CodeScanResponse mirrors the IaC scan result shape.
type CodeScanResponse struct {
	Critical int          `json:"critical"`
	High     int          `json:"high"`
	Medium   int          `json:"medium"`
	Low      int          `json:"low"`
	Findings []IaCFinding `json:"findings"`
}

// CodeScan runs the SAST rules engine over pasted source or a unified diff.
func (h *Handler) CodeScan(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req CodeScanRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}

	content := req.Content
	if req.DiffOnly {
		// keep only added lines from a unified diff (strip the leading '+').
		var b strings.Builder
		for _, ln := range strings.Split(content, "\n") {
			if strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++") {
				b.WriteString(ln[1:])
			}
			b.WriteByte('\n')
		}
		content = b.String()
	}

	resp := CodeScanResponse{Findings: []IaCFinding{}}
	for _, rule := range codeRules {
		for _, loc := range rule.re.FindAllStringIndex(content, 50) {
			line, snippet := lineAt(content, loc[0])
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
