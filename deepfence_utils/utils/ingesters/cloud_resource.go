package ingesters

import (
	"encoding/json"
	"fmt"
	"strings"
)

var (
	TopologyCloudResourceTypes = []string{
		// AWS specific types
		"aws_ec2_instance", "aws_eks_cluster", "aws_s3_bucket", "aws_lambda_function",
		"aws_ecs_task", "aws_ecs_cluster", "aws_ecr_repository", "aws_ecrpublic_repository",
		"aws_ecs_task", "aws_rds_db_instance", "aws_rds_db_cluster", "aws_ec2_application_load_balancer",
		"aws_ec2_classic_load_balancer", "aws_ec2_network_load_balancer",
		// GCP specific types
		"gcp_compute_instance", "gcp_sql_database_instance", "gcp_storage_bucket", "gcp_compute_disk",
		// Azure specific types
		"azure_compute_virtual_machine", "azure_app_service_function_app", "azure_storage_queue",
		"azure_storage_table", "azure_storage_container",
	}
)

type CloudResource struct {
	AccountID                      string           `json:"account_id"`
	Arn                            string           `json:"arn"`
	BlockPublicAcls                bool             `json:"block_public_acls,omitempty"`
	BlockPublicPolicy              bool             `json:"block_public_policy,omitempty"`
	BucketPolicyIsPublic           bool             `json:"bucket_policy_is_public,omitempty"`
	CloudProvider                  string           `json:"cloud_provider,omitempty"`
	ClusterArn                     string           `json:"cluster_arn,omitempty"`
	ClusterName                    string           `json:"cluster_name,omitempty"`
	RestrictPublicBuckets          bool             `json:"restrict_public_buckets,omitempty"`
	ID                             string           `json:"id"`
	IgnorePublicAcls               bool             `json:"ignore_public_acls,omitempty"`
	Name                           string           `json:"name"`
	HostName                       string           `json:"host_name"`
	Region                         string           `json:"region"`
	ResourceID                     string           `json:"resource_id"`
	IsEgress                       bool             `json:"is_egress"`
	InstanceID                     string           `json:"instance_id"`
	NetworkMode                    string           `json:"network_mode,omitempty"`
	Scheme                         string           `json:"scheme,omitempty"`
	DDClusterIDentifier            string           `json:"db_cluster_identifier,omitempty"`
	Connectivity                   string           `json:"connectivity,omitempty"`
	Group                          string           `json:"group,omitempty"`
	ServiceName                    string           `json:"service_name,omitempty"`
	TaskArn                        string           `json:"task_arn,omitempty"`
	TaskDefinitionArn              string           `json:"task_definition_arn,omitempty"`
	LastStatus                     string           `json:"last_status"`
	VpcID                          string           `json:"vpc_id,omitempty"`
	AllowBlobPublicAccess          bool             `json:"allow_blob_public_access,omitempty"`
	PublicAccess                   string           `json:"public_access,omitempty"`
	GroupID                        string           `json:"group_id,omitempty"`
	CidrIpv4                       string           `json:"cidr_ipv4,omitempty"`
	CidrIpv6                       string           `json:"cidr_ipv6,omitempty"`
	FromPort                       *int64           `json:"from_port,omitempty"`
	ToPort                         *int64           `json:"to_port,omitempty"`
	IPProtocol                     string           `json:"ip_protocol,omitempty"`
	SecurityGroupRuleID            string           `json:"security_group_rule_id,omitempty"`
	PublicNetworkAccess            string           `json:"public_network_access,omitempty"`
	StorageAccountName             string           `json:"storage_account_name,omitempty"`
	IamInstanceProfileArn          string           `json:"iam_instance_profile_arn,omitempty"`
	IamInstanceProfileID           string           `json:"iam_instance_profile_id,omitempty"`
	PublicIPAddress                string           `json:"public_ip_address"`
	PrivateIPAddress               string           `json:"private_ip_address,omitempty"`
	InstanceType                   string           `json:"instance_type,omitempty"`
	PrivateDNSName                 string           `json:"private_dns_name,omitempty"`
	Tags                           *json.RawMessage `json:"tags,omitempty"`
	PolicyStd                      *json.RawMessage `json:"policy_std,omitempty"`
	Containers                     *json.RawMessage `json:"containers,omitempty"`
	TaskDefinition                 *json.RawMessage `json:"task_definition,omitempty"`
	VpcOptions                     *json.RawMessage `json:"vpc_options,omitempty"`
	Policy                         *json.RawMessage `json:"policy,omitempty"`
	PublicIps                      *json.RawMessage `json:"public_ips,omitempty"`
	NetworkInterfaces              *json.RawMessage `json:"network_interfaces,omitempty"`
	IamPolicy                      *json.RawMessage `json:"iam_policy,omitempty"`
	IPConfiguration                *json.RawMessage `json:"ip_configuration,omitempty"`
	IngressSettings                string           `json:"ingress_settings,omitempty"`
	SecurityGroups                 *json.RawMessage `json:"security_groups,omitempty"`
	VpcSecurityGroups              *json.RawMessage `json:"vpc_security_groups,omitempty"`
	ContainerDefinitions           *json.RawMessage `json:"container_definitions,omitempty"`
	EventNotificationConfiguration *json.RawMessage `json:"event_notification_configuration,omitempty"`
	ResourceVpcConfig              *json.RawMessage `json:"resource_vpc_config,omitempty"`
	NetworkConfiguration           *json.RawMessage `json:"network_configuration,omitempty"`
	AttachedPolicyArns             *json.RawMessage `json:"attached_policy_arns"`
	CreateDate                     string           `json:"create_date,omitempty"`
	Groups                         *json.RawMessage `json:"groups"`
	InlinePolicies                 *json.RawMessage `json:"inline_policies"`
	Path                           string           `json:"path"`
	UserID                         string           `json:"user_id"`
	AccessLevel                    string           `json:"access_level"`
	Action                         string           `json:"action"`
	Description                    string           `json:"description"`
	Privilege                      string           `json:"privilege"`
	OrganizationID                 string           `json:"organization_id"`
	OrganizationMasterAccountArn   string           `json:"organization_master_account_arn"`
	OrganizationMasterAccountEmail string           `json:"organization_master_account_email"`
	TargetHealthDescriptions       *json.RawMessage `json:"target_health_descriptions"`
	InstanceProfileArns            *json.RawMessage `json:"instance_profile_arns"`
	Instances                      *json.RawMessage `json:"instances"`
	TargetGroupArn                 string           `json:"target_group_arn"`
	VpcSecurityGroupIDs            *json.RawMessage `json:"vpc_security_group_ids"`
	Users                          *json.RawMessage `json:"users"`
	UserGroups                     *json.RawMessage `json:"user-groups"`
	ResourcesVpcConfig             *json.RawMessage `json:"resources_vpc_config"`
	ResourceGroup                  string           `json:"resource_group,omitempty"`

	// --- Fields below were being silently dropped by json.Unmarshal (steampipe scanner
	// fetches them; this struct didn't declare them) before reaching Neo4j — the same bug
	// class discovered and fixed for aws_vpc_security_group_rule. Added so real (non-demo)
	// CSPM/compliance checks have the data the most common CIS-benchmark controls need.

	// IAM credential report / access keys (aws_iam_credential_report, aws_iam_access_key)
	UserArn                string `json:"user_arn,omitempty"`
	UserName               string `json:"user_name,omitempty"`
	UserCreationTime       string `json:"user_creation_time,omitempty"`
	MfaActive              bool   `json:"mfa_active,omitempty"`
	PasswordEnabled        bool   `json:"password_enabled,omitempty"`
	PasswordLastChanged    string `json:"password_last_changed,omitempty"`
	PasswordLastUsed       string `json:"password_last_used,omitempty"`
	AccessKeyID            string `json:"access_key_id,omitempty"`
	AccessKey1Active       bool   `json:"access_key_1_active,omitempty"`
	AccessKey1LastRotated  string `json:"access_key_1_last_rotated,omitempty"`
	AccessKey1LastUsedDate string `json:"access_key_1_last_used_date,omitempty"`
	AccessKey2Active       bool   `json:"access_key_2_active,omitempty"`
	AccessKey2LastRotated  string `json:"access_key_2_last_rotated,omitempty"`
	AccessKey2LastUsedDate string `json:"access_key_2_last_used_date,omitempty"`

	// IAM roles/users/groups/policies (aws_iam_role/user/group/policy)
	InlinePoliciesStd *json.RawMessage `json:"inline_policies_std,omitempty"`
	IsAttached        bool             `json:"is_attached,omitempty"`
	IsAWSManaged      bool             `json:"is_aws_managed,omitempty"`

	// KMS (aws_kms_key, gcp_kms_key)
	Aliases            *json.RawMessage `json:"aliases,omitempty"`
	KeyRotationEnabled bool             `json:"key_rotation_enabled,omitempty"`
	KeyState           string           `json:"key_state,omitempty"`
	KeyManager         string           `json:"key_manager,omitempty"`
	Origin             string           `json:"origin,omitempty"`
	DeletionDate       string           `json:"deletion_date,omitempty"`
	RotationPeriod     string           `json:"rotation_period,omitempty"`

	// S3 (aws_s3_bucket)
	ACL                               *json.RawMessage `json:"acl,omitempty"`
	LifecycleRules                    *json.RawMessage `json:"lifecycle_rules,omitempty"`
	Logging                           *json.RawMessage `json:"logging,omitempty"` // shared: s3 access logging + eks control-plane logging
	ObjectLockConfiguration           *json.RawMessage `json:"object_lock_configuration,omitempty"`
	ObjectOwnershipControls           *json.RawMessage `json:"object_ownership_controls,omitempty"`
	Replication                       *json.RawMessage `json:"replication,omitempty"`
	ServerSideEncryptionConfiguration *json.RawMessage `json:"server_side_encryption_configuration,omitempty"`
	VersioningEnabled                 bool             `json:"versioning_enabled,omitempty"`
	VersioningMFADelete               bool             `json:"versioning_mfa_delete,omitempty"`

	// RDS (aws_rds_db_instance, aws_rds_db_cluster)
	DBInstanceIdentifier             string           `json:"db_instance_identifier,omitempty"`
	DeletionProtection               bool             `json:"deletion_protection,omitempty"`
	Engine                           string           `json:"engine,omitempty"`
	MasterUserName                   string           `json:"master_user_name,omitempty"`
	MultiAZ                          bool             `json:"multi_az,omitempty"`
	Port                             *int64           `json:"port,omitempty"`
	PubliclyAccessible               bool             `json:"publicly_accessible,omitempty"`
	StorageEncrypted                 bool             `json:"storage_encrypted,omitempty"`
	IAMDatabaseAuthenticationEnabled bool             `json:"iam_database_authentication_enabled,omitempty"`
	EnabledCloudwatchLogsExports     *json.RawMessage `json:"enabled_cloudwatch_logs_exports,omitempty"`
	Members                          *json.RawMessage `json:"members,omitempty"`

	// EKS (aws_eks_cluster) — endpoint/version scalars; resources_vpc_config (public-access
	// flag lives inside it) and logging were already/now captured above.
	Endpoint         string           `json:"endpoint,omitempty"`
	Version          string           `json:"version,omitempty"`
	EncryptionConfig *json.RawMessage `json:"encryption_config,omitempty"`

	// CloudTrail (aws_cloudtrail_trail)
	IsLogging                  bool   `json:"is_logging,omitempty"`
	IsMultiRegionTrail         bool   `json:"is_multi_region_trail,omitempty"`
	IsOrganizationTrail        bool   `json:"is_organization_trail,omitempty"`
	LogFileValidationEnabled   bool   `json:"log_file_validation_enabled,omitempty"`
	IncludeGlobalServiceEvents bool   `json:"include_global_service_events,omitempty"`
	KMSKeyID                   string `json:"kms_key_id,omitempty"`
	S3BucketName               string `json:"s3_bucket_name,omitempty"`

	// Lambda / ECR (aws_lambda_function, aws_ecr_repository)
	Runtime                    string           `json:"runtime,omitempty"`
	VpcSubnetIds               *json.RawMessage `json:"vpc_subnet_ids,omitempty"`
	ImageScanningConfiguration *json.RawMessage `json:"image_scanning_configuration,omitempty"`
	ImageTagMutability         string           `json:"image_tag_mutability,omitempty"`
	RepositoryName             string           `json:"repository_name,omitempty"`

	// GuardDuty / EMR / ACM-PCA / EKS — systemic fix: these tables emit a bare "status"
	// column, distinct from the existing LastStatus ("last_status") field, which was
	// silently dropped everywhere it appeared (including GuardDuty enabled/disabled state).
	// Typed as RawMessage, not string: aws_guardduty_detector/aws_eks_cluster/
	// aws_acmpca_certificate_authority emit "status" as a plain JSON string, but
	// aws_emr_cluster's "status" is a nested JSON OBJECT (steampipe ColumnType_JSON) —
	// a plain `string` field would fail to unmarshal EMR rows entirely. RawMessage
	// accepts either shape; normalizeStatusField (in ToMap) stringifies only the object
	// case so plain-string status is never corrupted by an extra layer of JSON quoting.
	Status        *json.RawMessage `json:"status,omitempty"`
	Type          string           `json:"type,omitempty"` // shared: ACM-PCA CA type / SG-rule type
	MasterAccount *json.RawMessage `json:"master_account,omitempty"`

	// Security groups / firewalls (aws_vpc_security_group parent object, gcp_compute_firewall,
	// azure_network_security_group) — the per-rule table (aws_vpc_security_group_rule) is
	// already handled via FromPort/ToPort/etc; these are the parent resource's own fields.
	GroupName            string           `json:"group_name,omitempty"`
	IPPermissions        *json.RawMessage `json:"ip_permissions,omitempty"`
	IPPermissionsEgress  *json.RawMessage `json:"ip_permissions_egress,omitempty"`
	Allowed              *json.RawMessage `json:"allowed,omitempty"`
	SourceRanges         *json.RawMessage `json:"source_ranges,omitempty"`
	Direction            string           `json:"direction,omitempty"`
	Disabled             bool             `json:"disabled,omitempty"`
	LogConfigEnable      bool             `json:"log_config_enable,omitempty"`
	DefaultSecurityRules *json.RawMessage `json:"default_security_rules,omitempty"`
	SecurityRules        *json.RawMessage `json:"security_rules,omitempty"`

	// Azure Key Vault (azure_key_vault)
	EnableRBACAuthorization bool             `json:"enable_rbac_authorization,omitempty"`
	NetworkACLs             *json.RawMessage `json:"network_acls,omitempty"`
	PurgeProtectionEnabled  bool             `json:"purge_protection_enabled,omitempty"`
	SoftDeleteEnabled       bool             `json:"soft_delete_enabled,omitempty"`
}

func (c *CloudResource) ToMap() (map[string]interface{}, error) {
	out, err := json.Marshal(*c)
	if err != nil {
		return nil, err
	}
	bb := map[string]interface{}{}
	err = json.Unmarshal(out, &bb)
	if err != nil {
		return nil, err
	}

	bb = convertStructFieldToJSONString(bb, "task_definition")
	bb = convertStructFieldToJSONString(bb, "vpc_options")
	bb = convertStructFieldToJSONString(bb, "policy")
	bb = convertStructFieldToJSONString(bb, "public_ips")
	bb = convertStructFieldToJSONString(bb, "network_interfaces")
	bb = convertStructFieldToJSONString(bb, "iam_policy")
	bb = convertStructFieldToJSONString(bb, "ip_configuration")
	bb = convertStructFieldToJSONString(bb, "security_groups")
	bb = convertStructFieldToJSONString(bb, "vpc_security_groups")
	bb = convertStructFieldToJSONString(bb, "container_definitions")
	bb = convertStructFieldToJSONString(bb, "event_notification_configuration")
	bb = convertStructFieldToJSONString(bb, "resource_vpc_config")
	bb = convertStructFieldToJSONString(bb, "network_configuration")
	bb = convertStructFieldToJSONString(bb, "policy_std")
	bb = convertStructFieldToJSONString(bb, "attached_policy_arns")
	bb = convertStructFieldToJSONString(bb, "groups")
	bb = convertStructFieldToJSONString(bb, "inline_policies")
	bb = convertStructFieldToJSONString(bb, "instances")
	bb = convertStructFieldToJSONString(bb, "containers")
	bb = convertStructFieldToJSONString(bb, "target_health_descriptions")
	bb = convertStructFieldToJSONString(bb, "instance_profile_arns")
	bb = convertStructFieldToJSONString(bb, "users")
	bb = convertStructFieldToJSONString(bb, "user-groups")
	bb = convertStructFieldToJSONString(bb, "vpc_security_group_ids")
	bb = convertStructFieldToJSONString(bb, "resources_vpc_config")
	bb = convertStructFieldToJSONString(bb, "tags")
	bb = convertStructFieldToJSONString(bb, "inline_policies_std")
	bb = convertStructFieldToJSONString(bb, "aliases")
	bb = convertStructFieldToJSONString(bb, "acl")
	bb = convertStructFieldToJSONString(bb, "lifecycle_rules")
	bb = convertStructFieldToJSONString(bb, "logging")
	bb = convertStructFieldToJSONString(bb, "object_lock_configuration")
	bb = convertStructFieldToJSONString(bb, "object_ownership_controls")
	bb = convertStructFieldToJSONString(bb, "replication")
	bb = convertStructFieldToJSONString(bb, "server_side_encryption_configuration")
	bb = convertStructFieldToJSONString(bb, "enabled_cloudwatch_logs_exports")
	bb = convertStructFieldToJSONString(bb, "members")
	bb = convertStructFieldToJSONString(bb, "encryption_config")
	bb = convertStructFieldToJSONString(bb, "vpc_subnet_ids")
	bb = convertStructFieldToJSONString(bb, "image_scanning_configuration")
	bb = convertStructFieldToJSONString(bb, "master_account")
	bb = convertStructFieldToJSONString(bb, "ip_permissions")
	bb = convertStructFieldToJSONString(bb, "ip_permissions_egress")
	bb = convertStructFieldToJSONString(bb, "allowed")
	bb = convertStructFieldToJSONString(bb, "source_ranges")
	bb = convertStructFieldToJSONString(bb, "default_security_rules")
	bb = convertStructFieldToJSONString(bb, "security_rules")
	bb = convertStructFieldToJSONString(bb, "network_acls")
	bb = normalizeStatusField(bb)

	if strings.Contains(bb["resource_id"].(string), "azure") {
		if bb["resource_id"].(string) == "azure_compute_virtual_machine" {
			bb["node_id"] = bb["vm_id"]
		} else {
			bb["node_id"] = bb["name"]
		}
	} else {
		switch {
		case bb["arn"] != nil:
			bb["node_id"] = bb["arn"]
		case bb["id"] != nil:
			bb["node_id"] = bb["id"]
		case bb["resource_id"] != nil:
			bb["node_id"] = bb["resource_id"]
		default:
			bb["node_id"] = "error"
		}
	}
	accountID, present := bb["account_id"]
	if present {
		splits := strings.Split(fmt.Sprintf("%v", accountID), "-")
		if len(splits) > 2 {
			bb["cloud_provider"] = splits[2]
		}
	}

	bb["node_type"] = bb["resource_id"]
	cloudRegion := "global"
	if v, has := bb["region"]; has && v != nil {
		cloudRegion = v.(string)
	}
	bb["cloud_region"] = cloudRegion
	bb["node_name"] = bb["name"]

	return bb, nil
}

// normalizeStatusField handles the shared "status" property, which different steampipe
// tables emit as either a plain string (GuardDuty/EKS/ACM-PCA) or a nested JSON object
// (EMR's ClusterStatus). After the json.Marshal/Unmarshal round-trip in ToMap, a plain
// string decodes to a clean Go string already — leave it untouched. An object decodes to
// a map — stringify only that case, so Neo4j never receives an un-storable nested map, and
// plain-string status is never corrupted by an extra layer of JSON quoting (which
// convertStructFieldToJSONString would introduce by re-marshaling an already-decoded string).
func normalizeStatusField(bb map[string]interface{}) map[string]interface{} {
	if val, ok := bb["status"]; ok && val != nil {
		if _, isStr := val.(string); !isStr {
			if v, err := json.Marshal(val); err == nil {
				bb["status"] = string(v)
			} else {
				bb["status"] = "error"
			}
		}
	}
	return bb
}

func convertStructFieldToJSONString(bb map[string]interface{}, key string) map[string]interface{} {
	if val, ok := bb[key]; ok && val != nil {
		v, e := json.Marshal(val)
		if e == nil {
			bb[key] = string(v)
		} else {
			bb[key] = "error"
		}
	}
	return bb
}

type CloudResourceRefreshStatus struct {
	CloudNodeID     string `json:"cloud_node_id"`
	RefreshMessage  string `json:"refresh_message"`
	RefreshStatus   string `json:"refresh_status"`
	RefreshMetadata string `json:"refresh_metadata"`
	UpdatedAt       int64  `json:"updated_at"`
}

func (c *CloudResourceRefreshStatus) ToMap() map[string]interface{} {
	return map[string]interface{}{
		"cloud_node_id":    c.CloudNodeID,
		"refresh_message":  c.RefreshMessage,
		"refresh_status":   c.RefreshStatus,
		"refresh_metadata": c.RefreshMetadata,
		"updated_at":       c.UpdatedAt,
	}
}
