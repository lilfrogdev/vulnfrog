package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func certPoolFor(server *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return pool
}

func testCredentials() Credentials {
	return Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "SECRET-TEST-KEY",
		SessionToken:    "SESSION-TEST-TOKEN",
	}
}

func newClientForServer(t *testing.T, server *httptest.Server, airgap bool) *AWSClient {
	t.Helper()
	client, err := NewAWSClient(ClientOptions{
		Region:      "us-east-1",
		EndpointURL: server.URL,
		Airgap:      airgap,
		Credentials: testCredentials(),
		RootCAs:     certPoolFor(server),
		Now:         func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	return client
}

func TestReadOnlyAllowlistRejectsWrites(t *testing.T) {
	expected := map[string]string{
		"GetCallerIdentity":      "sts",
		"GetAccountSummary":      "iam",
		"ListUsers":              "iam",
		"ListMFADevices":         "iam",
		"ListAccessKeys":         "iam",
		"ListBuckets":            "s3",
		"GetPublicAccessBlock":   "s3",
		"GetBucketEncryption":    "s3",
		"DescribeSecurityGroups": "ec2",
		"DescribeInstances":      "ec2",
	}
	if len(readOnlyActions) != len(expected) {
		t.Fatalf("allowlist has %d actions, want %d", len(readOnlyActions), len(expected))
	}
	for action, spec := range readOnlyActions {
		wantService, ok := expected[action]
		if !ok {
			t.Fatalf("unexpected allowlisted action %q", action)
		}
		if spec.Service != wantService {
			t.Fatalf("allowlisted action %q service = %q, want %q", action, spec.Service, wantService)
		}
		if !strings.HasPrefix(action, "Get") && !strings.HasPrefix(action, "List") && !strings.HasPrefix(action, "Describe") {
			t.Fatalf("allowlisted action %q is not read-only prefixed", action)
		}
		if _, err := validateReadOnlyAction(spec.Service, action); err != nil {
			t.Fatalf("validateReadOnlyAction(%q, %q): %v", spec.Service, action, err)
		}
	}
	client, err := NewAWSClient(ClientOptions{
		Region:      "us-east-1",
		EndpointURL: "https://127.0.0.1:1",
		Credentials: testCredentials(),
	})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	rejectedQueries := []struct {
		service string
		action  string
	}{
		{"iam", "CreateAccessKey"},
		{"iam", "DeleteAccessKey"},
		{"iam", "CreateUser"},
		{"iam", "AttachUserPolicy"},
		{"sts", "AssumeRole"},
		{"ec2", "AuthorizeSecurityGroupIngress"},
		{"ec2", "TerminateInstances"},
		{"ec2", "RunInstances"},
		{"s3", "PutBucketPolicy"},
		{"iam", "ListBuckets"},
		{"iam", "DescribeInstances"},
	}
	for _, tc := range rejectedQueries {
		_, err := client.DoQuery(context.Background(), tc.service, tc.action, nil)
		if !errors.Is(err, ErrActionNotAllowed) {
			t.Fatalf("DoQuery(%q, %q) error = %v, want ErrActionNotAllowed", tc.service, tc.action, err)
		}
	}
	for _, action := range []string{"DeleteBucket", "PutBucketPolicy", "CreateBucket", "PutBucketEncryption"} {
		if _, err := client.DoS3(context.Background(), action, "example-bucket"); !errors.Is(err, ErrActionNotAllowed) {
			t.Fatalf("DoS3(%q) error = %v, want ErrActionNotAllowed", action, err)
		}
	}
	if _, err := client.DoS3(context.Background(), "GetPublicAccessBlock", ""); err == nil {
		t.Fatalf("expected error for empty bucket")
	}
	if _, err := client.DoS3(context.Background(), "GetPublicAccessBlock", "../escape"); err == nil {
		t.Fatalf("expected error for invalid bucket")
	}
}

func TestLiveTLSServerReadOnlyQueries(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 {
			t.Errorf("request did not use TLS 1.2+: %+v", r.TLS)
			http.Error(w, "tls required", http.StatusBadRequest)
			return
		}
		action := ""
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			action = r.Form.Get("Action")
		} else if r.Method == http.MethodGet {
			switch {
			case r.URL.Path == "/" && r.URL.RawQuery == "":
				action = "ListBuckets"
			case r.URL.Path == "/example-bucket" && strings.Contains(r.URL.RawQuery, "publicAccessBlock"):
				action = "GetPublicAccessBlock"
			case r.URL.Path == "/example-bucket" && strings.Contains(r.URL.RawQuery, "encryption"):
				action = "GetBucketEncryption"
			}
		}
		spec, ok := readOnlyActions[action]
		if !ok {
			t.Errorf("unexpected AWS request action %q method=%s path=%s", action, r.Method, r.URL.RequestURI())
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
			t.Errorf("missing SigV4 authorization for %s: %q", action, auth)
		}
		if !strings.Contains(auth, "/us-east-1/"+spec.Service+"/aws4_request") {
			t.Errorf("wrong signing scope for %s: %q", action, auth)
		}
		if !strings.Contains(auth, "SignedHeaders=") || !strings.Contains(auth, "Signature=") {
			t.Errorf("incomplete SigV4 authorization for %s: %q", action, auth)
		}
		mu.Lock()
		seen[action]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		var body string
		switch action {
		case "GetCallerIdentity":
			body = `<GetCallerIdentityResponse><GetCallerIdentityResult><UserId>u</UserId><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:root</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`
		case "GetAccountSummary":
			body = `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountAccessKeysPresent</key><value>1</value></entry><entry><key>AccountMFAEnabled</key><value>0</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`
		case "ListUsers":
			body = `<ListUsersResponse><ListUsersResult><Users><member><UserName>alice</UserName><Arn>arn:aws:iam::123456789012:user/alice</Arn><PasswordLastUsed>2026-01-01T00:00:00Z</PasswordLastUsed></member></Users><IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>`
		case "ListMFADevices":
			body = `<ListMFADevicesResponse><ListMFADevicesResult><MFADevices></MFADevices></ListMFADevicesResult></ListMFADevicesResponse>`
		case "ListAccessKeys":
			body = `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>AKIAOLD</AccessKeyId><Status>Active</Status><CreateDate>2024-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`
		case "ListBuckets":
			body = `<ListAllMyBucketsResult><Buckets><Bucket><Name>example-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>`
		case "GetPublicAccessBlock":
			body = `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`
		case "GetBucketEncryption":
			body = `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
		case "DescribeSecurityGroups":
			body = `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><groupName>default</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions><ipPermissionsEgress><item><ipProtocol>-1</ipProtocol><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissionsEgress></item></securityGroupInfo></DescribeSecurityGroupsResponse>`
		case "DescribeInstances":
			body = `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-test</instanceId><metadataOptions><httpTokens>optional</httpTokens></metadataOptions></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`
		}
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	client := newClientForServer(t, server, false)
	snapshot, err := CollectLiveSnapshot(context.Background(), client)
	if err != nil {
		t.Fatalf("CollectLiveSnapshot: %v", err)
	}
	if snapshot.AccountID != "123456789012" {
		t.Fatalf("account id = %q", snapshot.AccountID)
	}
	if snapshot.IAM == nil || snapshot.S3 == nil || snapshot.EC2SG == nil || snapshot.IMDSEKS == nil {
		t.Fatalf("missing collected sections: IAM=%v S3=%v EC2SG=%v IMDSEKS=%v errors=%v", snapshot.IAM != nil, snapshot.S3 != nil, snapshot.EC2SG != nil, snapshot.IMDSEKS != nil, snapshot.CollectionErrors)
	}
	if snapshot.KMS != nil {
		t.Fatalf("KMS must remain unobserved under the exact read-only allowlist")
	}
	if len(snapshot.IAM.Users) != 1 || snapshot.IAM.Users[0].UserName != "alice" || snapshot.IAM.Users[0].MFAEnabled {
		t.Fatalf("unexpected IAM users: %+v", snapshot.IAM.Users)
	}
	if len(snapshot.S3.Buckets) != 1 || snapshot.S3.Buckets[0].Encryption == nil || snapshot.S3.Buckets[0].Encryption.Algorithm != "AES256" {
		t.Fatalf("unexpected S3 buckets: %+v", snapshot.S3.Buckets)
	}
	if len(snapshot.EC2SG.SecurityGroups) != 1 || !snapshot.EC2SG.SecurityGroups[0].IsDefault {
		t.Fatalf("unexpected security groups: %+v", snapshot.EC2SG.SecurityGroups)
	}
	if len(snapshot.IMDSEKS.Instances) != 1 || snapshot.IMDSEKS.Instances[0].HTTPTokens != "optional" {
		t.Fatalf("unexpected instances: %+v", snapshot.IMDSEKS.Instances)
	}
	for _, action := range []string{"GetCallerIdentity", "GetAccountSummary", "ListUsers", "ListMFADevices", "ListAccessKeys", "ListBuckets", "GetPublicAccessBlock", "GetBucketEncryption", "DescribeSecurityGroups", "DescribeInstances"} {
		if seen[action] == 0 {
			t.Fatalf("expected live collection to call %s; seen=%v", action, seen)
		}
	}
	for action := range seen {
		if _, ok := readOnlyActions[action]; !ok {
			t.Fatalf("live collection called non-allowlisted action %q", action)
		}
	}
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
	if err != nil {
		t.Fatalf("EvaluateSnapshot live snapshot: %v", err)
	}
	if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative {
		t.Fatalf("live result should be partial because KMS/EKS actions are not allowlisted: %+v", result.CollectorReport)
	}
	if strings.Join(result.Summary.UnknownDomains, ",") != "kms,imds_eks" {
		t.Fatalf("unknown domains = %v, want kms and imds_eks", result.Summary.UnknownDomains)
	}
	foundRules := map[string]bool{}
	for _, finding := range result.Findings {
		foundRules[finding.RuleID] = true
	}
	for _, want := range []string{RuleIAM001, RuleIAM002, RuleS3003, RuleEC2001, RuleEC2002, RuleIMDS001} {
		if !foundRules[want] {
			t.Fatalf("missing live finding %s; found %v", want, foundRules)
		}
	}
}

func TestAirgapFailClosedBlocksAllNetwork(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer server.Close()
	client := newClientForServer(t, server, true)
	_, err := client.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil)
	if !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("DoQuery error = %v, want ErrAirgapBlocked", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "airgap") {
		t.Fatalf("error message should mention airgap: %v", err)
	}
	if _, err := client.DoS3(context.Background(), "ListBuckets", ""); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("DoS3 error = %v, want ErrAirgapBlocked", err)
	}
	if _, err := CollectLiveSnapshot(context.Background(), client); !errors.Is(err, ErrAirgapBlocked) {
		t.Fatalf("CollectLiveSnapshot error = %v, want ErrAirgapBlocked", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("airgap client made %d network requests", hits.Load())
	}
	if _, err := NewAWSClient(ClientOptions{EndpointURL: "https://127.0.0.1:1", Airgap: true, Credentials: testCredentials()}); err != nil {
		t.Fatalf("airgap client construction should not require network: %v", err)
	}
}

func TestEndpointValidationTLSAndLoopbackPolicy(t *testing.T) {
	badEndpoints := []string{
		"http://example.com",
		"http://10.0.0.1:8080",
		"ftp://example.com",
		"https://user:pass@example.com",
		"https://example.com?foo=bar",
		"https://example.com#frag",
		"not-a-url",
	}
	for _, endpoint := range badEndpoints {
		if _, err := NewAWSClient(ClientOptions{EndpointURL: endpoint, Credentials: testCredentials()}); err == nil {
			t.Fatalf("NewAWSClient accepted invalid endpoint %q", endpoint)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "https://example.com"} {
		if _, err := NewAWSClient(ClientOptions{EndpointURL: endpoint, Credentials: testCredentials()}); err != nil {
			t.Fatalf("NewAWSClient rejected endpoint %q: %v", endpoint, err)
		}
	}
	client, err := NewAWSClient(ClientOptions{EndpointURL: "https://example.com", Credentials: testCredentials()})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", client.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS config must enforce TLS 1.2+, got %+v", transport.TLSClientConfig)
	}
	if transport.Proxy != nil {
		t.Fatalf("proxy must be disabled for predictable egress")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err := client.httpClient.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
	}

	var negotiated uint16
	strict := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		negotiated = r.TLS.Version
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	strict.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	strict.StartTLS()
	defer strict.Close()
	strictClient, err := NewAWSClient(ClientOptions{
		Region:      "us-east-1",
		EndpointURL: strict.URL,
		Credentials: testCredentials(),
		RootCAs:     certPoolFor(strict),
		Now:         func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewAWSClient strict: %v", err)
	}
	if _, err := strictClient.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil); err != nil {
		t.Fatalf("TLS 1.2 request failed: %v", err)
	}
	if negotiated != tls.VersionTLS12 {
		t.Fatalf("negotiated TLS version = 0x%x, want TLS 1.2", negotiated)
	}

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("plaintext loopback request missing SigV4 header")
		}
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	defer plain.Close()
	plainClient, err := NewAWSClient(ClientOptions{
		Region:      "us-east-1",
		EndpointURL: plain.URL,
		Credentials: testCredentials(),
		Now:         func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewAWSClient plain loopback: %v", err)
	}
	if _, err := plainClient.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil); err != nil {
		t.Fatalf("plaintext loopback mock request failed: %v", err)
	}
}

func TestRegionalEndpointsAndSigningRegions(t *testing.T) {
	client, err := NewAWSClient(ClientOptions{Region: "eu-west-1", Credentials: testCredentials()})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	wantURLs := map[string]string{
		"ec2": "https://ec2.eu-west-1.amazonaws.com",
		"iam": "https://iam.amazonaws.com",
		"sts": "https://sts.eu-west-1.amazonaws.com",
		"s3":  "https://s3.eu-west-1.amazonaws.com",
	}
	wantRegions := map[string]string{
		"ec2": "eu-west-1",
		"iam": "us-east-1",
		"sts": "eu-west-1",
		"s3":  "eu-west-1",
	}
	for service, wantURL := range wantURLs {
		u, err := client.baseURL(service)
		if err != nil {
			t.Fatalf("baseURL(%s): %v", service, err)
		}
		if u.String() != wantURL {
			t.Fatalf("baseURL(%s) = %q, want %q", service, u.String(), wantURL)
		}
		if got := client.signingRegion(service); got != wantRegions[service] {
			t.Fatalf("signingRegion(%s) = %q, want %q", service, got, wantRegions[service])
		}
		req, err := http.NewRequest(http.MethodGet, wantURL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		signNow := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := SignRequest(req, nil, testCredentials(), client.signingRegion(service), service, signNow); err != nil {
			t.Fatalf("SignRequest(%s): %v", service, err)
		}
		auth := req.Header.Get("Authorization")
		wantScope := "/" + wantRegions[service] + "/" + service + "/aws4_request"
		if !strings.Contains(auth, wantScope) {
			t.Fatalf("Authorization for %s = %q, want scope %q", service, auth, wantScope)
		}
	}

	defaultClient, err := NewAWSClient(ClientOptions{Credentials: testCredentials()})
	if err != nil {
		t.Fatalf("NewAWSClient default: %v", err)
	}
	for service, wantURL := range map[string]string{
		"sts": "https://sts.us-east-1.amazonaws.com",
		"s3":  "https://s3.us-east-1.amazonaws.com",
		"ec2": "https://ec2.us-east-1.amazonaws.com",
		"iam": "https://iam.amazonaws.com",
	} {
		u, err := defaultClient.baseURL(service)
		if err != nil || u.String() != wantURL {
			t.Fatalf("default baseURL(%s) = %v, err=%v, want %q", service, u, err, wantURL)
		}
		if got := defaultClient.signingRegion(service); got != "us-east-1" {
			t.Fatalf("default signingRegion(%s) = %q", service, got)
		}
	}

	for _, region := range []string{"eu-west-1.evil.com", "eu-west-1/x", "us-east-1\nbad", "US-EAST-1", "us_east_1"} {
		if _, err := NewAWSClient(ClientOptions{Region: region, Credentials: testCredentials()}); err == nil {
			t.Fatalf("NewAWSClient accepted invalid region %q", region)
		}
	}
}

func TestRedirectRefusalDoesNotLeakAuth(t *testing.T) {
	var targetHits atomic.Int32
	var targetAuth atomic.Value
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		targetAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, "<ok/>")
	}))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("redirector request missing auth header")
		}
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()
	client := newClientForServer(t, redirector, false)
	_, err := client.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil)
	if err == nil {
		t.Fatalf("expected redirect to be rejected")
	}
	if !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), "302") {
		t.Fatalf("redirect error not clear: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests", targetHits.Load())
	}
	if targetAuth.Load() != nil {
		t.Fatalf("authorization header leaked to redirect target")
	}
}

func TestBoundedResponseBodyAndSecretRedaction(t *testing.T) {
	secret := testCredentials().SecretAccessKey
	sessionToken := testCredentials().SessionToken
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied %s %s</Message></Error></ErrorResponse>`, secret, sessionToken)
		case 1:
			_, _ = io.WriteString(w, strings.Repeat("A", MaxResponseBodySize+1))
		}
	}))
	defer server.Close()
	client := newClientForServer(t, server, false)
	_, err := client.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil)
	if err == nil {
		t.Fatalf("expected AccessDenied error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), sessionToken) {
		t.Fatalf("error leaked AWS secret or session token: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error did not mark redacted values: %v", err)
	}
	awsErr, ok := AsAWSError(err)
	if !ok || awsErr.Code != "AccessDenied" || awsErr.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected AWS error: %#v ok=%v", awsErr, ok)
	}
	mode.Store(1)
	_, err = client.DoQuery(context.Background(), "sts", "GetCallerIdentity", nil)
	if err == nil {
		t.Fatalf("expected oversized response error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized response error = %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), sessionToken) {
		t.Fatalf("oversized error leaked credentials: %v", err)
	}
}

func TestMissingCredentialsAndNetworkErrorRedaction(t *testing.T) {
	client, err := NewAWSClient(ClientOptions{Region: "us-east-1", EndpointURL: "https://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = client.DoQuery(ctx, "sts", "GetCallerIdentity", nil)
	if err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("missing credentials error = %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("credentials error leaked secret material")
	}
}
