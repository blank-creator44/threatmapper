package handler

import (
	"net/http"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// AI-SPM (AI Security Posture Management) — discovers managed AI services in
// the cloud estate and builds an AI-BOM of AI/ML libraries from dependency
// data, then flags posture risks. Discovery-only over data we already hold.

// aiServiceKeywords match managed AI/ML cloud services by resource type.
var aiServiceKeywords = []string{
	"sagemaker", "bedrock", "comprehend", "rekognition", "textract",
	"polly", "lex", "transcribe", "translate", "kendra", "forecast",
	"personalize", "q_business", "q_apps", "ml_", "machinelearning",
	"cognitiveservices", "openai", "vertex", "aiplatform",
}

// aiLibKeywords match AI/ML SDKs & frameworks in dependency names (AI-BOM).
var aiLibKeywords = []string{
	"openai", "anthropic", "langchain", "llama", "llamaindex", "tensorflow",
	"pytorch", "torch", "transformers", "huggingface", "sentence-transformers",
	"vllm", "onnx", "keras", "scikit-learn", "spacy", "diffusers", "ollama",
	"cohere", "mistral", "litellm",
}

// AIService is one discovered managed AI/ML cloud resource.
type AIService struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Account string `json:"account"`
	Region  string `json:"region"`
}

// AIComponent is one AI/ML library found in dependencies (AI-BOM entry).
type AIComponent struct {
	Package   string `json:"package"`
	VulnCount int64  `json:"vuln_count"`
	MaxRisk   int64  `json:"max_risk"`
}

// AIPostureResponse is the AI-SPM view payload.
type AIPostureResponse struct {
	AIServiceCount   int64         `json:"ai_service_count"`
	AIComponentCount int64         `json:"ai_component_count"`
	ShadowAI         int64         `json:"shadow_ai"`
	AIServices       []AIService   `json:"ai_services"`
	AIComponents     []AIComponent `json:"ai_components"`
}

// GetAIPosture returns the AI security posture: discovered managed AI services
// (from cloud inventory) and an AI-BOM of AI/ML libraries (from dependency
// findings), with a shadow-AI signal.
func (h *Handler) GetAIPosture(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := AIPostureResponse{AIServices: []AIService{}, AIComponents: []AIComponent{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// managed AI/ML cloud services, by resource type
	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		WHERE any(k IN $kw WHERE toLower(coalesce(r.node_type,'')) CONTAINS k)
		RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name,
		       coalesce(r.node_type,'') AS type, coalesce(r.account_id,'') AS account,
		       coalesce(r.cloud_region, r.region, '') AS region
		LIMIT 200`,
		map[string]interface{}{"kw": aiServiceKeywords}); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.AIServices = append(resp.AIServices, AIService{
					Name: recStr(rec, "name"), Type: recStr(rec, "type"),
					Account: recStr(rec, "account"), Region: recStr(rec, "region"),
				})
			}
		}
	}
	resp.AIServiceCount = int64(len(resp.AIServices))

	// AI-BOM: AI/ML libraries found in dependency (vulnerability) data
	if res, err := session.Run(ctx, `
		MATCH (v:Vulnerability)
		WHERE coalesce(v.cve_caused_by_package,'') <> ''
		  AND any(k IN $kw WHERE toLower(v.cve_caused_by_package) CONTAINS k)
		WITH v.cve_caused_by_package AS pkg, count(v) AS vc, max(coalesce(v.df_risk_score,0)) AS mr
		RETURN pkg, vc, mr ORDER BY mr DESC LIMIT 200`,
		map[string]interface{}{"kw": aiLibKeywords}); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				resp.AIComponents = append(resp.AIComponents, AIComponent{
					Package: recStr(rec, "pkg"), VulnCount: ovInt(rec, "vc"), MaxRisk: ovInt(rec, "mr"),
				})
			}
		}
	}
	resp.AIComponentCount = int64(len(resp.AIComponents))

	// shadow AI: AI libraries running without any managed/governed AI service
	if resp.AIComponentCount > 0 && resp.AIServiceCount == 0 {
		resp.ShadowAI = resp.AIComponentCount
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
