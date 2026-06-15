// Command deepfence-ciem-collector pulls AWS IAM identities (users/roles),
// analyzes their effective privilege (admin/wildcard), MFA, access-key age and
// directly-attached policies, scores each identity's CIEM risk/toxicity, and
// writes CloudIAMIdentity nodes + CAN_ASSUME trust edges into the graph.
//
// Foundation for identity-aware attack paths (CIEM). See docs/adr/0002.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	_ = flag.Bool("once", true, "run once and exit (default)")
	flag.Parse()

	accountID := os.Getenv("CLOUD_ACCOUNT_ID")
	region := env("AWS_REGION", "us-east-1")
	neoHost := env("DEEPFENCE_NEO4J_HOST", "deepfence-neo4j")
	neoPort := env("DEEPFENCE_NEO4J_BOLT_PORT", "7687")
	neoUser := env("DEEPFENCE_NEO4J_USER", "neo4j")
	neoPass := env("DEEPFENCE_NEO4J_PASSWORD", "e16908ffa5b9f8e9d4ed")
	if accountID == "" {
		log.Fatal("CLOUD_ACCOUNT_ID is required")
	}

	ctx := context.Background()

	// AWS creds: explicit env keys if provided, else default chain.
	var optFns []func(*awsconfig.LoadOptions) error
	optFns = append(optFns, awsconfig.WithRegion(region))
	if ak := os.Getenv("AWS_ACCESS_KEY_ID"); ak != "" {
		optFns = append(optFns, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(ak, os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN"))))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, optFns...)
	if err != nil {
		log.Fatalf("aws config: %v", err)
	}

	client := iam.NewFromConfig(cfg)

	log.Printf("CIEM collector: pulling IAM identities for account %s", accountID)
	ids, err := CollectIdentities(ctx, client, accountID)
	if err != nil {
		log.Fatalf("collect: %v", err)
	}

	admins := 0
	for _, id := range ids {
		if id.IsAdmin {
			admins++
		}
	}

	uri := fmt.Sprintf("bolt://%s:%s", neoHost, neoPort)
	written, toxic, err := WriteIdentities(ctx, uri, neoUser, neoPass, ids)
	if err != nil {
		log.Fatalf("write graph: %v", err)
	}

	log.Printf("CIEM collector done: %d identities (%d admin, %d toxic) written to graph",
		written, admins, toxic)
}
