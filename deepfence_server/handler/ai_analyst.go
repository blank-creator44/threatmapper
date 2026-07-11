package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/deepfence/ThreatMapper/deepfence_server/model"
	generative_ai_integration "github.com/deepfence/ThreatMapper/deepfence_server/pkg/generative-ai-integration"
	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/encryption"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Kyro9 AI Security Analyst — a bring-your-own-model AI that turns the security
// graph into answers. Gathers live context from the graph, then asks the
// configured GenAI integration (self-hosted / Groq / OpenRouter — no lock-in).
// Falls back to a deterministic graph-derived analysis when no model is
// configured. POST /deepfence/lookup/ai-analyst.

// AIAnalystRequest carries the analyst question.
type AIAnalystRequest struct {
	Question string `json:"question"`
}

// AIAnalystResponse is the analyst answer + provenance.
type AIAnalystResponse struct {
	Answer  string `json:"answer"`
	Source  string `json:"source"` // "ai" | "graph"
	Context string `json:"context"`
}

// buildSecurityContext summarizes the live security graph as prompt context.
func (h *Handler) buildSecurityContext(ctx context.Context, session neo4j.SessionWithContext) string {
	var b strings.Builder
	if rec := readSingle(ctx, session, `MATCH (c:CloudCompliance)
		RETURN sum(CASE WHEN c.status='alarm' THEN 1 ELSE 0 END) AS alarm,
		       sum(CASE WHEN c.status='ok' THEN 1 ELSE 0 END) AS ok`); rec != nil {
		alarm, ok := ovInt(rec, "alarm"), ovInt(rec, "ok")
		pct := 0.0
		if alarm+ok > 0 {
			pct = float64(ok) / float64(alarm+ok) * 100
		}
		fmt.Fprintf(&b, "- Compliance: %.1f%% (%d failing controls, %d passing).\n", pct, alarm, ok)
	}
	if res, err := session.Run(ctx, `MATCH (r:CloudResource)
		WHERE coalesce(r.public_ip_address,'')<>'' OR r.bucket_policy_is_public=true
		RETURN coalesce(r.node_name,r.node_id,'') AS name, coalesce(r.node_type,'') AS type LIMIT 10`, nil); err == nil {
		if recs, _ := res.Collect(ctx); len(recs) > 0 {
			b.WriteString("- Internet-exposed assets: ")
			names := []string{}
			for _, rec := range recs {
				names = append(names, recStr(rec, "name")+" ("+recStr(rec, "type")+")")
			}
			b.WriteString(strings.Join(names, ", ") + ".\n")
		}
	}
	if rec := readSingle(ctx, session, `MATCH (a)-[:MATCHES_IOC]->(:MalwareIOC) RETURN count(DISTINCT a) AS c`); rec != nil {
		if n := ovInt(rec, "c"); n > 0 {
			fmt.Fprintf(&b, "- %d asset(s) match a known malware IOC.\n", n)
		}
	}
	if rec := readSingle(ctx, session, `MATCH (i:CloudIAMIdentity)
		RETURN count(i) AS total, sum(CASE WHEN i.is_admin THEN 1 ELSE 0 END) AS admin,
		       sum(CASE WHEN i.toxic THEN 1 ELSE 0 END) AS toxic`); rec != nil {
		fmt.Fprintf(&b, "- Identities: %d total, %d admin, %d toxic.\n",
			ovInt(rec, "total"), ovInt(rec, "admin"), ovInt(rec, "toxic"))
	}
	if res, err := session.Run(ctx, `MATCH (c:CloudCompliance) WHERE c.status='alarm'
		AND NOT (c.title CONTAINS 'managed policies should be attached' OR c.title CONTAINS 'policy should be in use')
		RETURN coalesce(c.title,c.control_id,'') AS control, count(*) AS cnt
		ORDER BY cnt DESC LIMIT 5`, nil); err == nil {
		if recs, _ := res.Collect(ctx); len(recs) > 0 {
			b.WriteString("- Top failing controls: ")
			ctrls := []string{}
			for _, rec := range recs {
				ctrls = append(ctrls, fmt.Sprintf("%s (x%d)", recStr(rec, "control"), ovInt(rec, "cnt")))
			}
			b.WriteString(strings.Join(ctrls, "; ") + ".\n")
		}
	}
	if b.Len() == 0 {
		return "No significant findings in the connected environment."
	}
	return b.String()
}

// streamGenAI sends a prompt to the configured default GenAI integration and
// invokes onToken for each streamed fragment as it arrives. Errors if none is
// configured. Shared by the streaming (SSE) and collecting handlers.
func (h *Handler) streamGenAI(ctx context.Context, prompt string, onToken func(string)) error {
	pgClient, err := directory.PostgresClient(ctx)
	if err != nil {
		return err
	}
	dbIntegration, err := pgClient.GetDefaultGenerativeAiIntegration(ctx)
	if err != nil {
		return err
	}
	aesValue, err := model.GetAESValueForEncryption(ctx, pgClient)
	if err != nil {
		return err
	}
	aes := encryption.AES{}
	if err := json.Unmarshal(aesValue, &aes); err != nil {
		return err
	}
	integration, err := generative_ai_integration.NewGenerativeAiIntegrationFromDBEntry(ctx, dbIntegration.IntegrationType, dbIntegration.Config)
	if err != nil {
		return err
	}
	if err := integration.DecryptSecret(aes); err != nil {
		return err
	}

	ch := make(chan string, 32)
	done := make(chan error, 1)
	go func() { done <- integration.Message(ctx, prompt, ch) }()

	deadline := time.After(90 * time.Second)
	for {
		select {
		case msg := <-ch:
			if msg == model.GenerativeAiIntegrationExitMessage {
				return nil
			}
			onToken(msg)
		case err := <-done:
			time.Sleep(50 * time.Millisecond)
			for {
				select {
				case msg := <-ch:
					if msg != model.GenerativeAiIntegrationExitMessage {
						onToken(msg)
					}
				default:
					return err
				}
			}
		case <-deadline:
			return nil
		}
	}
}

// runGenAI collects the full streamed response into a string.
func (h *Handler) runGenAI(ctx context.Context, prompt string) (string, error) {
	var sb strings.Builder
	err := h.streamGenAI(ctx, prompt, func(s string) { sb.WriteString(s) })
	if err != nil && sb.Len() == 0 {
		return "", err
	}
	return sb.String(), nil
}

// buildAnalystPrompt gathers live graph context and returns the analyst prompt
// plus the raw context (used for the graph-only fallback).
func (h *Handler) buildAnalystPrompt(ctx context.Context, question string) (string, string) {
	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		return "", ""
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	contextText := h.buildSecurityContext(ctx, session)
	session.Close(ctx)

	prompt := "You are Kyro9, an expert cloud security analyst. Live environment context " +
		"from the security graph:\n" + contextText +
		"\n\nUser question: " + question +
		"\n\nAnswer in under 180 words. Give the specific top risks, why each matters, and " +
		"concrete remediation steps. Reference the actual assets/findings above."
	return prompt, contextText
}

// graphFallbackAnswer is the deterministic answer used when no model is configured.
func graphFallbackAnswer(contextText string) string {
	return "Based on your live security graph:\n\n" + contextText +
		"\nPrioritized guidance:\n" +
		"1. Remove public access from internet-exposed assets first — they are the most " +
		"directly reachable attack surface.\n" +
		"2. Investigate any assets matching malware IOCs immediately (assume compromise).\n" +
		"3. Right-size admin/toxic identities to cut blast radius.\n" +
		"4. Work down the top failing controls by affected-resource count.\n\n" +
		"(Configure a GenAI integration under Settings to get AI-generated, conversational analysis.)"
}

// AISecurityAnalyst answers a security question grounded in the graph context.
func (h *Handler) AISecurityAnalyst(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req AIAnalystRequest
	_ = httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req)
	question := strings.TrimSpace(req.Question)
	if question == "" {
		question = "What are my top security risks right now and how should I fix them first?"
	}

	prompt, contextText := h.buildAnalystPrompt(ctx, question)

	resp := AIAnalystResponse{Context: contextText, Source: "ai"}
	answer, err := h.runGenAI(ctx, prompt)
	if err != nil || strings.TrimSpace(answer) == "" {
		if err != nil {
			log.Info().Msgf("ai-analyst: GenAI unavailable (%v); using graph analysis", err)
		}
		resp.Source = "graph"
		resp.Answer = graphFallbackAnswer(contextText)
	} else {
		resp.Answer = answer
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}

// AISecurityAnalystStream is the token-streaming (SSE) variant used by the
// chatbot: it emits each model fragment as it arrives so the answer appears
// live. Frames are `data: {json}\n\n` — {"source":...}, {"t":fragment},
// {"done":true}, or {"error":...}. POST /deepfence/lookup/ai-analyst-stream.
func (h *Handler) AISecurityAnalystStream(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req AIAnalystRequest
	_ = httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req)
	question := strings.TrimSpace(req.Question)
	if question == "" {
		question = "What are my top security risks right now and how should I fix them first?"
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable nginx response buffering
	w.WriteHeader(http.StatusOK)

	send := func(obj map[string]interface{}) {
		b, _ := json.Marshal(obj)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	prompt, contextText := h.buildAnalystPrompt(ctx, question)

	send(map[string]interface{}{"source": "ai"})
	streamed := false
	gerr := h.streamGenAI(ctx, prompt, func(tok string) {
		streamed = true
		send(map[string]interface{}{"t": tok})
	})
	if gerr != nil && !streamed {
		log.Info().Msgf("ai-analyst-stream: GenAI unavailable (%v); using graph analysis", gerr)
		send(map[string]interface{}{"source": "graph"})
		send(map[string]interface{}{"t": graphFallbackAnswer(contextText)})
	}
	send(map[string]interface{}{"done": true})
}
