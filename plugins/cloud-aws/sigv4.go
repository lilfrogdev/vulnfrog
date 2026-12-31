package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

func (c Credentials) Valid() bool {
	return strings.TrimSpace(c.AccessKeyID) != "" && strings.TrimSpace(c.SecretAccessKey) != ""
}

func (c Credentials) Redacted() string {
	if c.AccessKeyID == "" {
		return "Credentials{empty}"
	}
	visible := c.AccessKeyID
	if len(visible) > 4 {
		visible = visible[:4] + "****"
	}
	return "Credentials{" + visible + "}"
}

func SignRequest(req *http.Request, body []byte, creds Credentials, region, service string, now time.Time) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("request is required")
	}
	if !creds.Valid() {
		return fmt.Errorf("AWS credentials are incomplete")
	}
	if strings.TrimSpace(service) == "" {
		return fmt.Errorf("AWS signing service is required")
	}
	if strings.TrimSpace(region) == "" {
		region = "us-east-1"
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return fmt.Errorf("request host is required")
	}
	req.Host = host
	req.Header.Del("Authorization")
	req.Header.Set("X-Amz-Date", amzDate)
	if strings.TrimSpace(creds.SessionToken) != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	payloadHash := sha256Hex(body)
	if service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req.Header, host)
	query, err := canonicalQueryString(req.URL.RawQuery)
	if err != nil {
		return err
	}
	uri := canonicalURI(req.URL)
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	canonicalRequest := canonicalRequestString(method, uri, query, canonicalHeaders, signedHeaders, payloadHash)
	scope := date + "/" + strings.TrimSpace(region) + "/" + strings.TrimSpace(service) + "/aws4_request"
	stringToSign := stringToSignValue(amzDate, scope, canonicalRequest)
	key := deriveSigningKey(creds.SecretAccessKey, date, strings.TrimSpace(region), strings.TrimSpace(service))
	signature := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
	auth := "AWS4-HMAC-SHA256 Credential=" + creds.AccessKeyID + "/" + scope +
		", SignedHeaders=" + signedHeaders + ", Signature=" + signature
	req.Header.Set("Authorization", auth)
	return nil
}

func canonicalRequestString(method, uri, query, canonicalHeaders, signedHeaders, payloadHash string) string {
	return method + "\n" +
		uri + "\n" +
		query + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash
}

func stringToSignValue(amzDate, scope, canonicalRequest string) string {
	return "AWS4-HMAC-SHA256\n" +
		amzDate + "\n" +
		scope + "\n" +
		sha256Hex([]byte(canonicalRequest))
}

func deriveSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalURI(u *url.URL) string {
	if u == nil || u.Path == "" {
		return "/"
	}
	return awsURIEncode(u.Path, false)
}

func canonicalQueryString(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", fmt.Errorf("invalid AWS query string: %w", err)
	}
	type pair struct {
		key   string
		value string
	}
	var pairs []pair
	for key, vals := range values {
		encodedKey := awsURIEncode(key, true)
		if len(vals) == 0 {
			pairs = append(pairs, pair{key: encodedKey, value: ""})
			continue
		}
		for _, val := range vals {
			pairs = append(pairs, pair{key: encodedKey, value: awsURIEncode(val, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].value < pairs[j].value
	})
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, p.key+"="+p.value)
	}
	return strings.Join(parts, "&"), nil
}

func buildCanonicalHeaders(header http.Header, host string) (string, string) {
	values := map[string][]string{}
	for key, vals := range header {
		lower := strings.ToLower(strings.TrimSpace(key))
		switch lower {
		case "", "authorization", "user-agent", "content-length", "accept-encoding", "connection", "expect", "host":
			continue
		}
		for _, val := range vals {
			normalized := normalizeHeaderValue(val)
			values[lower] = append(values[lower], normalized)
		}
	}
	values["host"] = []string{normalizeHeaderValue(host)}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var builder strings.Builder
	for _, name := range names {
		builder.WriteString(name)
		builder.WriteByte(':')
		builder.WriteString(strings.Join(values[name], ","))
		builder.WriteByte('\n')
	}
	return builder.String(), strings.Join(names, ";")
}

func normalizeHeaderValue(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func awsURIEncode(value string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var builder strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (c == '/' && !encodeSlash) {
			builder.WriteByte(c)
			continue
		}
		builder.WriteByte('%')
		builder.WriteByte(hexDigits[c>>4])
		builder.WriteByte(hexDigits[c&0x0f])
	}
	return builder.String()
}
