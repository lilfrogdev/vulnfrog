package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxLivePages = 20

func CollectLiveSnapshot(ctx context.Context, client *AWSClient) (*AccountSnapshot, error) {
	if client == nil {
		return nil, fmt.Errorf("AWS client is required")
	}
	if client.airgap {
		return nil, fmt.Errorf("%w: live AWS collection refused", ErrAirgapBlocked)
	}
	now := client.now().UTC()
	snapshot := &AccountSnapshot{
		Region:           client.region,
		CollectedAt:      &now,
		CollectionErrors: map[string]string{},
	}
	accountID, err := fetchCallerIdentity(ctx, client)
	if err != nil {
		snapshot.CollectionErrors["sts"] = client.sanitize(err.Error())
	} else {
		snapshot.AccountID = accountID
	}
	if iam, iamErr := collectLiveIAM(ctx, client); iamErr != nil {
		snapshot.CollectionErrors["iam"] = client.sanitize(iamErr.Error())
	} else {
		snapshot.IAM = iam
	}
	if s3, s3Err := collectLiveS3(ctx, client); s3Err != nil {
		snapshot.CollectionErrors["s3"] = client.sanitize(s3Err.Error())
	} else {
		snapshot.S3 = s3
	}
	if sg, sgErr := collectLiveSecurityGroups(ctx, client); sgErr != nil {
		snapshot.CollectionErrors["ec2_sg"] = client.sanitize(sgErr.Error())
	} else {
		snapshot.EC2SG = sg
	}
	instances, instTruncated, instErr := collectLiveInstances(ctx, client)
	if instErr != nil {
		snapshot.CollectionErrors["imds_eks"] = client.sanitize("EKS collection unavailable: EKS API actions are not in the read-only allowlist; DescribeInstances: " + instErr.Error())
	} else {
		section := &IMDSEKSSnapshot{Instances: instances}
		msg := "EKS collection unavailable: EKS API actions are not in the read-only allowlist"
		if instTruncated {
			section.SectionStatus = SectionStatus{Truncated: true}
			msg += "; pagination limit reached (truncated)"
		}
		snapshot.IMDSEKS = section
		snapshot.CollectionErrors["imds_eks"] = msg
	}
	snapshot.CollectionErrors["kms"] = "KMS collection unavailable: KMS API actions are not in the read-only allowlist"
	return snapshot, nil
}

func fetchCallerIdentity(ctx context.Context, client *AWSClient) (string, error) {
	body, err := client.DoQuery(ctx, "sts", "GetCallerIdentity", nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Result struct {
			Account string `xml:"Account"`
			Arn     string `xml:"Arn"`
			UserID  string `xml:"UserId"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("parse STS GetCallerIdentity response: %w", err)
	}
	if strings.TrimSpace(resp.Result.Account) == "" {
		return "", fmt.Errorf("STS GetCallerIdentity response missing account")
	}
	return strings.TrimSpace(resp.Result.Account), nil
}

type iamUserXML struct {
	UserName         string `xml:"UserName"`
	Arn              string `xml:"Arn"`
	PasswordEnabled  bool   `xml:"PasswordEnabled"`
	PasswordLastUsed string `xml:"PasswordLastUsed"`
}

func collectLiveIAM(ctx context.Context, client *AWSClient) (*IAMSnapshot, error) {
	summaryBody, err := client.DoQuery(ctx, "iam", "GetAccountSummary", nil)
	if err != nil {
		return nil, err
	}
	var summaryResp struct {
		Result struct {
			Entries []struct {
				Key   string `xml:"key"`
				Value string `xml:"value"`
			} `xml:"SummaryMap>entry"`
		} `xml:"GetAccountSummaryResult"`
	}
	if err := xml.Unmarshal(summaryBody, &summaryResp); err != nil {
		return nil, fmt.Errorf("parse IAM GetAccountSummary response: %w", err)
	}
	summary := AccountSummary{}
	for _, entry := range summaryResp.Result.Entries {
		value, _ := strconv.Atoi(strings.TrimSpace(entry.Value))
		switch strings.TrimSpace(entry.Key) {
		case "AccountAccessKeysPresent":
			summary.RootAccessKeysPresent = value > 0
		case "AccountMFAEnabled":
			summary.RootMFAEnabled = value > 0
		}
	}
	users, truncated, err := listLiveIAMUsers(ctx, client)
	if err != nil {
		return nil, err
	}
	snapshot := &IAMSnapshot{AccountSummary: summary}
	if truncated {
		snapshot.SectionStatus = SectionStatus{Truncated: true}
		return snapshot, nil
	}
	for _, user := range users {
		name := strings.TrimSpace(user.UserName)
		if name == "" {
			continue
		}
		iamUser := IAMUser{
			UserName:     name,
			ARN:          strings.TrimSpace(user.Arn),
			ConsoleLogin: user.PasswordEnabled || strings.TrimSpace(user.PasswordLastUsed) != "",
		}
		mfaBody, err := client.DoQuery(ctx, "iam", "ListMFADevices", url.Values{"UserName": {name}})
		if err != nil {
			return nil, err
		}
		var mfaResp struct {
			Result struct {
				Devices []struct {
					SerialNumber string `xml:"SerialNumber"`
				} `xml:"MFADevices>member"`
			} `xml:"ListMFADevicesResult"`
		}
		if err := xml.Unmarshal(mfaBody, &mfaResp); err != nil {
			return nil, fmt.Errorf("parse IAM ListMFADevices response: %w", err)
		}
		iamUser.MFAEnabled = len(mfaResp.Result.Devices) > 0
		keysBody, err := client.DoQuery(ctx, "iam", "ListAccessKeys", url.Values{"UserName": {name}})
		if err != nil {
			return nil, err
		}
		keys, err := parseAccessKeys(keysBody)
		if err != nil {
			return nil, err
		}
		iamUser.AccessKeys = keys
		snapshot.Users = append(snapshot.Users, iamUser)
	}
	return snapshot, nil
}

func listLiveIAMUsers(ctx context.Context, client *AWSClient) ([]iamUserXML, bool, error) {
	var users []iamUserXML
	marker := ""
	for page := 0; page < maxLivePages; page++ {
		params := url.Values{}
		if marker != "" {
			params.Set("Marker", marker)
		}
		body, err := client.DoQuery(ctx, "iam", "ListUsers", params)
		if err != nil {
			return nil, false, err
		}
		var resp struct {
			Result struct {
				Users       []iamUserXML `xml:"Users>member"`
				IsTruncated bool         `xml:"IsTruncated"`
				Marker      string       `xml:"Marker"`
			} `xml:"ListUsersResult"`
		}
		if err := xml.Unmarshal(body, &resp); err != nil {
			return nil, false, fmt.Errorf("parse IAM ListUsers response: %w", err)
		}
		users = append(users, resp.Result.Users...)
		if !resp.Result.IsTruncated || strings.TrimSpace(resp.Result.Marker) == "" {
			marker = ""
			break
		}
		marker = strings.TrimSpace(resp.Result.Marker)
	}
	return users, marker != "", nil
}

func parseAccessKeys(body []byte) ([]IAMAccessKey, error) {
	var resp struct {
		Result struct {
			Metadata []struct {
				AccessKeyID string `xml:"AccessKeyId"`
				Status      string `xml:"Status"`
				CreateDate  string `xml:"CreateDate"`
			} `xml:"AccessKeyMetadata>member"`
		} `xml:"ListAccessKeysResult"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse IAM ListAccessKeys response: %w", err)
	}
	keys := make([]IAMAccessKey, 0, len(resp.Result.Metadata))
	for _, meta := range resp.Result.Metadata {
		key := IAMAccessKey{
			AccessKeyID: strings.TrimSpace(meta.AccessKeyID),
			Status:      strings.TrimSpace(meta.Status),
		}
		if rawDate := strings.TrimSpace(meta.CreateDate); rawDate != "" {
			if parsed, err := time.Parse(time.RFC3339, rawDate); err == nil {
				utc := parsed.UTC()
				key.CreatedAt = &utc
			}
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func collectLiveS3(ctx context.Context, client *AWSClient) (*S3Snapshot, error) {
	body, err := client.DoS3(ctx, "ListBuckets", "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Buckets []struct {
			Name string `xml:"Name"`
		} `xml:"Buckets>Bucket"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse S3 ListBuckets response: %w", err)
	}
	snapshot := &S3Snapshot{Buckets: make([]S3Bucket, 0, len(resp.Buckets))}
	for _, listed := range resp.Buckets {
		name := strings.TrimSpace(listed.Name)
		if name == "" {
			continue
		}
		bucket := S3Bucket{Name: name}
		pabBody, err := client.DoS3(ctx, "GetPublicAccessBlock", name)
		if err != nil {
			if isNotFoundOrMissingConfig(err) {
				bucket.PublicAccessBlock = nil
			} else {
				return nil, err
			}
		} else {
			pab, err := parsePublicAccessBlock(pabBody)
			if err != nil {
				return nil, err
			}
			bucket.PublicAccessBlock = pab
		}
		encBody, err := client.DoS3(ctx, "GetBucketEncryption", name)
		if err != nil {
			if isNotFoundOrMissingConfig(err) {
				bucket.Encryption = nil
			} else {
				return nil, err
			}
		} else {
			enc, err := parseBucketEncryption(encBody)
			if err != nil {
				return nil, err
			}
			bucket.Encryption = enc
		}
		snapshot.Buckets = append(snapshot.Buckets, bucket)
	}
	return snapshot, nil
}

func isNotFoundOrMissingConfig(err error) bool {
	awsErr, ok := AsAWSError(err)
	if !ok {
		return false
	}
	if awsErr.StatusCode == 404 {
		return true
	}
	switch awsErr.Code {
	case "NoSuchPublicAccessBlockConfiguration", "ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucketPolicy":
		return true
	}
	return false
}

func parsePublicAccessBlock(body []byte) (*S3PublicAccessBlock, error) {
	var resp struct {
		BlockPublicAcls       string `xml:"BlockPublicAcls"`
		IgnorePublicAcls      string `xml:"IgnorePublicAcls"`
		BlockPublicPolicy     string `xml:"BlockPublicPolicy"`
		RestrictPublicBuckets string `xml:"RestrictPublicBuckets"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse S3 GetPublicAccessBlock response: %w", err)
	}
	return &S3PublicAccessBlock{
		BlockPublicAcls:       parseXMLBool(resp.BlockPublicAcls),
		IgnorePublicAcls:      parseXMLBool(resp.IgnorePublicAcls),
		BlockPublicPolicy:     parseXMLBool(resp.BlockPublicPolicy),
		RestrictPublicBuckets: parseXMLBool(resp.RestrictPublicBuckets),
	}, nil
}

func parseBucketEncryption(body []byte) (*S3Encryption, error) {
	var resp struct {
		Rules []struct {
			Apply struct {
				SSEAlgorithm   string `xml:"SSEAlgorithm"`
				KMSMasterKeyID string `xml:"KMSMasterKeyID"`
			} `xml:"ApplyServerSideEncryptionByDefault"`
		} `xml:"Rule"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse S3 GetBucketEncryption response: %w", err)
	}
	for _, rule := range resp.Rules {
		alg := strings.TrimSpace(rule.Apply.SSEAlgorithm)
		if alg != "" {
			return &S3Encryption{Algorithm: alg, KMSKeyID: strings.TrimSpace(rule.Apply.KMSMasterKeyID)}, nil
		}
	}
	return nil, nil
}

func parseXMLBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes":
		return true
	default:
		return false
	}
}

type sgRuleXML struct {
	IPProtocol string `xml:"ipProtocol"`
	FromPort   int    `xml:"fromPort"`
	ToPort     int    `xml:"toPort"`
	IPRanges   []struct {
		CidrIP string `xml:"cidrIp"`
	} `xml:"ipRanges>item"`
	IPv6Ranges []struct {
		CidrIPv6 string `xml:"cidrIpv6"`
	} `xml:"ipv6Ranges>item"`
}

type securityGroupXML struct {
	GroupID   string      `xml:"groupId"`
	GroupName string      `xml:"groupName"`
	Ingress   []sgRuleXML `xml:"ipPermissions>item"`
	Egress    []sgRuleXML `xml:"ipPermissionsEgress>item"`
}

func convertSGRule(rule sgRuleXML) SecurityGroupRule {
	out := SecurityGroupRule{
		Protocol: strings.TrimSpace(rule.IPProtocol),
		FromPort: rule.FromPort,
		ToPort:   rule.ToPort,
	}
	for _, r := range rule.IPRanges {
		if cidr := strings.TrimSpace(r.CidrIP); cidr != "" {
			out.IPRanges = append(out.IPRanges, cidr)
		}
	}
	for _, r := range rule.IPv6Ranges {
		if cidr := strings.TrimSpace(r.CidrIPv6); cidr != "" {
			out.IPv6Ranges = append(out.IPv6Ranges, cidr)
		}
	}
	return out
}

func collectLiveSecurityGroups(ctx context.Context, client *AWSClient) (*EC2SGSnapshot, error) {
	snapshot := &EC2SGSnapshot{}
	nextToken := ""
	for page := 0; page < maxLivePages; page++ {
		params := url.Values{}
		if nextToken != "" {
			params.Set("NextToken", nextToken)
		}
		body, err := client.DoQuery(ctx, "ec2", "DescribeSecurityGroups", params)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Groups []struct {
				GroupID   string      `xml:"groupId"`
				GroupName string      `xml:"groupName"`
				Ingress   []sgRuleXML `xml:"ipPermissions>item"`
				Egress    []sgRuleXML `xml:"ipPermissionsEgress>item"`
			} `xml:"securityGroupInfo>item"`
			NextToken string `xml:"nextToken"`
		}
		if err := xml.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("parse EC2 DescribeSecurityGroups response: %w", err)
		}
		for _, item := range resp.Groups {
			group := SecurityGroup{
				GroupID:   strings.TrimSpace(item.GroupID),
				GroupName: strings.TrimSpace(item.GroupName),
				IsDefault: strings.EqualFold(strings.TrimSpace(item.GroupName), "default"),
			}
			for _, rule := range item.Ingress {
				group.Ingress = append(group.Ingress, convertSGRule(rule))
			}
			for _, rule := range item.Egress {
				group.Egress = append(group.Egress, convertSGRule(rule))
			}
			snapshot.SecurityGroups = append(snapshot.SecurityGroups, group)
		}
		if strings.TrimSpace(resp.NextToken) == "" {
			nextToken = ""
			break
		}
		nextToken = strings.TrimSpace(resp.NextToken)
	}
	if nextToken != "" {
		snapshot.SectionStatus = SectionStatus{Truncated: true}
	}
	return snapshot, nil
}

func collectLiveInstances(ctx context.Context, client *AWSClient) ([]EC2Instance, bool, error) {
	var instances []EC2Instance
	nextToken := ""
	for page := 0; page < maxLivePages; page++ {
		params := url.Values{}
		if nextToken != "" {
			params.Set("NextToken", nextToken)
		}
		body, err := client.DoQuery(ctx, "ec2", "DescribeInstances", params)
		if err != nil {
			return nil, false, err
		}
		var resp struct {
			Reservations []struct {
				Instances []struct {
					InstanceID      string `xml:"instanceId"`
					MetadataOptions struct {
						HTTPTokens string `xml:"httpTokens"`
					} `xml:"metadataOptions"`
				} `xml:"instancesSet>item"`
			} `xml:"reservationSet>item"`
			NextToken string `xml:"nextToken"`
		}
		if err := xml.Unmarshal(body, &resp); err != nil {
			return nil, false, fmt.Errorf("parse EC2 DescribeInstances response: %w", err)
		}
		for _, reservation := range resp.Reservations {
			for _, item := range reservation.Instances {
				id := strings.TrimSpace(item.InstanceID)
				if id == "" {
					continue
				}
				instances = append(instances, EC2Instance{
					InstanceID: id,
					HTTPTokens: strings.TrimSpace(item.MetadataOptions.HTTPTokens),
				})
			}
		}
		if strings.TrimSpace(resp.NextToken) == "" {
			nextToken = ""
			break
		}
		nextToken = strings.TrimSpace(resp.NextToken)
	}
	return instances, nextToken != "", nil
}
