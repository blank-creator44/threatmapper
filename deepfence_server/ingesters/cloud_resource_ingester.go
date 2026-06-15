package ingesters

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	"github.com/deepfence/ThreatMapper/deepfence_utils/utils"
	ingestersUtil "github.com/deepfence/ThreatMapper/deepfence_utils/utils/ingesters"
	"github.com/twmb/franz-go/pkg/kgo"
)

type CloudResourceIngester struct{}

func NewCloudResourceIngester() KafkaIngester[[]ingestersUtil.CloudResource] {
	return &CloudResourceIngester{}
}

// isAWSOwnedNoise drops AWS-owned, account-default resources that exist in every
// account and aren't customer-managed — they flood the inventory without value:
//   - AWS-managed IAM policies (arn:aws:iam::aws:policy/...), ~1100+ per account
//   - AWS-owned SSM documents (reserved AWS*/Amazon* name prefixes), ~13k+ per account
// Customer-managed policies/documents (their own account ARNs, non-reserved names)
// are kept.
func isAWSOwnedNoise(c ingestersUtil.CloudResource) bool {
	switch c.ResourceID {
	case "aws_iam_policy":
		return strings.HasPrefix(c.Arn, "arn:aws:iam::aws:")
	case "aws_ssm_document":
		return strings.Contains(c.Arn, ":document/AWS") ||
			strings.Contains(c.Arn, ":document/Amazon")
	}
	return false
}

func (tc *CloudResourceIngester) Ingest(
	ctx context.Context,
	cs []ingestersUtil.CloudResource,
	ingestC chan *kgo.Record,
) error {

	tenantID, err := directory.ExtractNamespace(ctx)
	if err != nil {
		return err
	}

	rh := []kgo.RecordHeader{
		{Key: "namespace", Value: []byte(tenantID)},
	}

	skipped := 0
	for _, c := range cs {
		if isAWSOwnedNoise(c) {
			skipped++
			continue
		}
		cb, err := json.Marshal(c)
		if err != nil {
			log.Error().Msg(err.Error())
		} else {
			ingestC <- &kgo.Record{
				Topic:   utils.TopicWithNamespace(utils.CloudResource, string(tenantID)),
				Value:   cb,
				Headers: rh,
			}
		}
	}
	if skipped > 0 {
		log.Info().Msgf("cloud-resource ingest: skipped %d AWS-owned default resources (managed policies / AWS SSM docs)", skipped)
	}

	return nil
}

type CloudResourceRefreshStatusIngester struct{}

func NewCloudResourceRefreshStatusIngester() KafkaIngester[[]ingestersUtil.CloudResourceRefreshStatus] {
	return &CloudResourceRefreshStatusIngester{}
}

func (tc *CloudResourceRefreshStatusIngester) Ingest(
	ctx context.Context,
	cs []ingestersUtil.CloudResourceRefreshStatus,
	ingestC chan *kgo.Record,
) error {

	tenantID, err := directory.ExtractNamespace(ctx)
	if err != nil {
		return err
	}

	rh := []kgo.RecordHeader{
		{Key: "namespace", Value: []byte(tenantID)},
	}

	for _, c := range cs {
		cb, err := json.Marshal(c)
		if err != nil {
			log.Error().Msg(err.Error())
		} else {
			ingestC <- &kgo.Record{
				Topic:   utils.TopicWithNamespace(utils.CloudResourceRefreshStatus, string(tenantID)),
				Value:   cb,
				Headers: rh,
			}
		}
	}

	return nil

}
