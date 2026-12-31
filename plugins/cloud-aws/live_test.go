package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type liveMockState struct {
	truncateIAM        bool
	truncateSecurity   bool
	truncateInstances  bool
	iamListRequestCnt  int
	sgRequestCnt       int
	instanceRequestCnt int
}

func liveMockBody(action string, state *liveMockState) string {
	switch action {
	case "GetCallerIdentity":
		return `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`
	case "GetAccountSummary":
		return `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`
	case "ListUsers":
		state.iamListRequestCnt++
		if state.truncateIAM {
			return `<ListUsersResponse><ListUsersResult><Users><member><UserName>alice</UserName></member></Users><IsTruncated>true</IsTruncated><Marker>next-marker</Marker></ListUsersResult></ListUsersResponse>`
		}
		return `<ListUsersResponse><ListUsersResult><Users></Users><IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>`
	case "ListBuckets":
		return `<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`
	case "DescribeSecurityGroups":
		state.sgRequestCnt++
		if state.truncateSecurity {
			return `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><groupName>default</groupName></item></securityGroupInfo><nextToken>next-token</nextToken></DescribeSecurityGroupsResponse>`
		}
		return `<DescribeSecurityGroupsResponse><securityGroupInfo></securityGroupInfo></DescribeSecurityGroupsResponse>`
	case "DescribeInstances":
		state.instanceRequestCnt++
		if state.truncateInstances {
			return `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId></item></instancesSet></item></reservationSet><nextToken>next-token</nextToken></DescribeInstancesResponse>`
		}
		return `<DescribeInstancesResponse><reservationSet></reservationSet></DescribeInstancesResponse>`
	}
	return ""
}

func newLiveMockClient(t *testing.T, state *liveMockState) *AWSClient {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := ""
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			action = r.Form.Get("Action")
		} else if r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "" {
			action = "ListBuckets"
		}
		body := liveMockBody(action, state)
		if body == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	client, err := NewAWSClient(ClientOptions{
		Region:      "us-east-1",
		EndpointURL: server.URL,
		Credentials: testCredentials(),
		RootCAs:     certPoolFor(server),
		Now:         func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewAWSClient: %v", err)
	}
	return client
}

func TestLivePaginationExhaustionMarksTruncated(t *testing.T) {
	t.Run("iam", func(t *testing.T) {
		state := &liveMockState{truncateIAM: true}
		client := newLiveMockClient(t, state)
		snapshot, err := CollectLiveSnapshot(context.Background(), client)
		if err != nil {
			t.Fatalf("CollectLiveSnapshot: %v", err)
		}
		if snapshot.IAM == nil || !snapshot.IAM.Truncated {
			t.Fatalf("IAM section must be marked truncated: %+v", snapshot.IAM)
		}
		if state.iamListRequestCnt != maxLivePages {
			t.Fatalf("ListUsers calls = %d, want %d", state.iamListRequestCnt, maxLivePages)
		}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		assertTruncatedReport(t, result)
		if result.CollectorReport.Domains["iam"] != "unknown" {
			t.Fatalf("domains[iam] = %q, want unknown", result.CollectorReport.Domains["iam"])
		}
		if !strings.Contains(result.CollectorReport.Error, "truncated") {
			t.Fatalf("collector_report.error = %q, want truncated detail", result.CollectorReport.Error)
		}
	})

	t.Run("ec2_sg", func(t *testing.T) {
		state := &liveMockState{truncateSecurity: true}
		client := newLiveMockClient(t, state)
		snapshot, err := CollectLiveSnapshot(context.Background(), client)
		if err != nil {
			t.Fatalf("CollectLiveSnapshot: %v", err)
		}
		if snapshot.EC2SG == nil || !snapshot.EC2SG.Truncated {
			t.Fatalf("EC2SG section must be marked truncated: %+v", snapshot.EC2SG)
		}
		if state.sgRequestCnt != maxLivePages {
			t.Fatalf("DescribeSecurityGroups calls = %d, want %d", state.sgRequestCnt, maxLivePages)
		}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		assertTruncatedReport(t, result)
		if result.CollectorReport.Domains["ec2_sg"] != "unknown" {
			t.Fatalf("domains[ec2_sg] = %q, want unknown", result.CollectorReport.Domains["ec2_sg"])
		}
	})

	t.Run("instances", func(t *testing.T) {
		state := &liveMockState{truncateInstances: true}
		client := newLiveMockClient(t, state)
		snapshot, err := CollectLiveSnapshot(context.Background(), client)
		if err != nil {
			t.Fatalf("CollectLiveSnapshot: %v", err)
		}
		if snapshot.IMDSEKS == nil || !snapshot.IMDSEKS.Truncated {
			t.Fatalf("IMDSEKS section must be marked truncated: %+v", snapshot.IMDSEKS)
		}
		if state.instanceRequestCnt != maxLivePages {
			t.Fatalf("DescribeInstances calls = %d, want %d", state.instanceRequestCnt, maxLivePages)
		}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		assertTruncatedReport(t, result)
	})

	t.Run("truncation alone prevents complete", func(t *testing.T) {
		snapshot := completeFixture(t)
		snapshot.EC2SG.SectionStatus.Truncated = true
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		assertTruncatedReport(t, result)
		if result.CollectorReport.Domains["ec2_sg"] != "unknown" {
			t.Fatalf("domains[ec2_sg] = %q, want unknown", result.CollectorReport.Domains["ec2_sg"])
		}
	})

	t.Run("filtered single-check pagination truncation reports partial", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			check string
			state liveMockState
		}{
			{name: "iam", check: "aws-iam", state: liveMockState{truncateIAM: true}},
			{name: "ec2-sg", check: "aws-ec2-sg", state: liveMockState{truncateSecurity: true}},
			{name: "imds-eks", check: "aws-imds-eks", state: liveMockState{truncateInstances: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := tc.state
				client := newLiveMockClient(t, &st)
				snapshot, err := CollectLiveSnapshot(context.Background(), client)
				if err != nil {
					t.Fatalf("CollectLiveSnapshot: %v", err)
				}
				result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Checks: []string{tc.check}})
				if err != nil {
					t.Fatalf("EvaluateSnapshot: %v", err)
				}
				assertTruncatedReport(t, result)
			})
		}
	})
}

func assertTruncatedReport(t *testing.T, result *ScanResult) {
	t.Helper()
	if !result.CollectorReport.Truncated {
		t.Fatalf("collector_report.truncated = false, want true")
	}
	if result.CollectorReport.Status != "partial" {
		t.Fatalf("collector_report.status = %q, want partial", result.CollectorReport.Status)
	}
	if result.CollectorReport.Authoritative || result.Summary.Complete || result.Summary.Authoritative {
		t.Fatalf("truncated result must not be authoritative or complete: report=%+v summary=%+v", result.CollectorReport, result.Summary)
	}
}
