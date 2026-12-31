package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSigV4OfficialIAMVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	creds := Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	}
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	if err := SignRequest(req, nil, creds, "us-east-1", "iam", now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization = %q, want %q", got, wantAuth)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Fatalf("X-Amz-Date = %q", got)
	}
	if got := req.Header.Get("X-Amz-Content-Sha256"); got != "" {
		t.Fatalf("IAM request unexpectedly included X-Amz-Content-Sha256 = %q", got)
	}

	query, err := canonicalQueryString(req.URL.RawQuery)
	if err != nil {
		t.Fatalf("canonicalQueryString: %v", err)
	}
	if query != "Action=ListUsers&Version=2010-05-08" {
		t.Fatalf("canonical query = %q", query)
	}
	if uri := canonicalURI(req.URL); uri != "/" {
		t.Fatalf("canonical URI = %q, want /", uri)
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	headers.Set("X-Amz-Date", "20150830T123600Z")
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(headers, "iam.amazonaws.com")
	if signedHeaders != "content-type;host;x-amz-date" {
		t.Fatalf("signed headers = %q", signedHeaders)
	}
	wantHeaders := "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n"
	if canonicalHeaders != wantHeaders {
		t.Fatalf("canonical headers = %q, want %q", canonicalHeaders, wantHeaders)
	}
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	canonical := canonicalRequestString("GET", "/", query, canonicalHeaders, signedHeaders, emptyHash)
	wantCanonical := "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:iam.amazonaws.com\n" +
		"x-amz-date:20150830T123600Z\n\n" +
		"content-type;host;x-amz-date\n" +
		emptyHash
	if canonical != wantCanonical {
		t.Fatalf("canonical request mismatch:\ngot:\n%s\nwant:\n%s", canonical, wantCanonical)
	}
	wantSTS := "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if got := stringToSignValue("20150830T123600Z", "20150830/us-east-1/iam/aws4_request", canonical); got != wantSTS {
		t.Fatalf("string to sign mismatch:\ngot:\n%s\nwant:\n%s", got, wantSTS)
	}
}

func TestSigV4S3SessionTokenAndCanonicalization(t *testing.T) {
	baseCreds := Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "secret-key-material",
	}
	withToken := baseCreds
	withToken.SessionToken = "session-token-material"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sign := func(creds Credentials, body []byte) *http.Request {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://s3.amazonaws.com/example-bucket?encryption=", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if err := SignRequest(req, body, creds, "", "s3", now); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		return req
	}
	reqA := sign(baseCreds, nil)
	reqB := sign(withToken, nil)
	reqBody := sign(withToken, []byte("different"))
	if reqB.Header.Get("X-Amz-Security-Token") != "session-token-material" {
		t.Fatalf("missing session token header")
	}
	if got := reqB.Header.Get("X-Amz-Content-Sha256"); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("S3 content hash = %q", got)
	}
	authB := reqB.Header.Get("Authorization")
	if !strings.Contains(authB, "Credential=AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request") {
		t.Fatalf("Authorization scope missing: %q", authB)
	}
	if !strings.Contains(authB, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Fatalf("SignedHeaders = %q", authB)
	}
	if reqA.Header.Get("Authorization") == authB {
		t.Fatalf("session token did not change signature")
	}
	if authB == reqBody.Header.Get("Authorization") {
		t.Fatalf("payload did not change signature")
	}
	query, err := canonicalQueryString("z=last&a=hello%20world&a=first&empty=")
	if err != nil {
		t.Fatalf("canonicalQueryString: %v", err)
	}
	if query != "a=first&a=hello%20world&empty=&z=last" {
		t.Fatalf("canonical query = %q", query)
	}
	uriReq, _ := http.NewRequest(http.MethodGet, "https://example.com/a%20b/%7Etilde", nil)
	if got := canonicalURI(uriReq.URL); got != "/a%20b/~tilde" {
		t.Fatalf("canonical URI = %q", got)
	}
	if err := SignRequest(nil, nil, baseCreds, "us-east-1", "iam", now); err == nil {
		t.Fatalf("expected error for nil request")
	}
	if err := SignRequest(reqA, nil, Credentials{AccessKeyID: "x"}, "us-east-1", "iam", now); err == nil {
		t.Fatalf("expected error for incomplete credentials")
	}
	if got := withToken.Redacted(); strings.Contains(got, withToken.SessionToken) || strings.Contains(got, withToken.SecretAccessKey) || strings.Contains(got, withToken.AccessKeyID) {
		t.Fatalf("Redacted leaked credentials: %q", got)
	}
}
