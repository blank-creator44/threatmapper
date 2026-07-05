package handler

import (
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// DSPM (Data Security Posture Management) — discovers cloud data stores,
// classifies them by likely sensitivity, and flags public / exposed ones.
// Discovery over existing cloud inventory + secret-scan findings.

// dataStoreKeywords match data-bearing resource types.
var dataStoreKeywords = []string{
	"s3_bucket", "rds", "db_instance", "db_cluster", "dynamodb", "redshift",
	"efs", "elasticache", "documentdb", "athena", "glue", "lake", "bucket",
	"storage_account", "blob", "sql_database", "cosmos", "bigquery", "cloud_sql",
}

// sensitiveKeywords flag a data store name as likely holding sensitive data.
var sensitiveKeywords = []string{
	"pii", "customer", "cust", "user", "export", "backup", "payment", "billing",
	"finance", "health", "phi", "ssn", "secret", "cred", "private", "confidential",
}

// DataStore is one discovered data store.
type DataStore struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Sensitivity string `json:"sensitivity"`
	Public      bool   `json:"public"`
	Account     string `json:"account"`
	Region      string `json:"region"`
}

// DSPMResponse is the DSPM view payload.
type DSPMResponse struct {
	TotalStores     int64       `json:"total_stores"`
	PublicStores    int64       `json:"public_stores"`
	SensitiveStores int64       `json:"sensitive_stores"`
	ExposedSecrets  int64       `json:"exposed_secrets"`
	DataStores      []DataStore `json:"data_stores"`
}

func classifySensitivity(name string) string {
	n := strings.ToLower(name)
	for _, k := range sensitiveKeywords {
		if strings.Contains(n, k) {
			return "sensitive"
		}
	}
	return "standard"
}

// GetDSPM returns data security posture — discovered data stores with
// sensitivity classification and public-exposure flags.
func (h *Handler) GetDSPM(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	resp := DSPMResponse{DataStores: []DataStore{}}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if res, err := session.Run(ctx, `
		MATCH (r:CloudResource)
		WHERE any(k IN $kw WHERE toLower(coalesce(r.node_type,'')) CONTAINS k)
		RETURN coalesce(r.node_name, r.resource_id, r.node_id, '') AS name,
		       coalesce(r.node_type,'') AS type,
		       coalesce(r.bucket_policy_is_public,false) AS public,
		       coalesce(r.account_id,'') AS account,
		       coalesce(r.cloud_region, r.region, '') AS region
		LIMIT 500`, map[string]interface{}{"kw": dataStoreKeywords}); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				ds := DataStore{
					Name: recStr(rec, "name"), Type: recStr(rec, "type"),
					Account: recStr(rec, "account"), Region: recStr(rec, "region"),
				}
				if v, ok := rec.Get("public"); ok {
					ds.Public, _ = v.(bool)
				}
				ds.Sensitivity = classifySensitivity(ds.Name)
				resp.TotalStores++
				if ds.Public {
					resp.PublicStores++
				}
				if ds.Sensitivity == "sensitive" {
					resp.SensitiveStores++
				}
				resp.DataStores = append(resp.DataStores, ds)
			}
		}
	}

	// exposed credentials = sensitive data leakage (secret-scan findings)
	if rec := readSingle(ctx, session, `MATCH (s:Secret) RETURN count(s) AS c`); rec != nil {
		resp.ExposedSecrets = ovInt(rec, "c")
	}

	if err := httpext.JSON(w, http.StatusOK, resp); err != nil {
		log.Error().Msg(err.Error())
	}
}
