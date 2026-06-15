package openai

import (
	"github.com/deepfence/ThreatMapper/deepfence_server/pkg/generative-ai-integration/common"
)

const (
	defaultModelTemperature = 0.7

	ModelGPT4 = "gpt-4"
)

type OpenAI struct {
	common.GenerativeAiIntegrationCommon
	APIKey string `json:"api_key" validate:"required" required:"true"`
	// ModelID is the chat model to use. For OpenAI-compatible providers (e.g. Groq)
	// this is the provider's model id, so it is no longer restricted to "gpt-4".
	ModelID string `json:"model_id" validate:"required" required:"true"`
	// APIBaseURL optionally overrides the OpenAI endpoint to point at an
	// OpenAI-compatible provider (e.g. Groq: https://api.groq.com/openai/v1).
	// Empty means the default OpenAI endpoint.
	APIBaseURL string `json:"api_base_url,omitempty"`
}
