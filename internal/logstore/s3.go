package logstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	s3DefaultRegion  = "us-east-1"
	s3DefaultTimeout = 60 * time.Second
)

type S3Config struct {
	Endpoint   string
	Region     string
	Bucket     string
	Prefix     string
	AccessKey  string
	SecretKey  string
	HTTPClient *http.Client
}

type S3ParquetStore struct {
	local    *ParquetStore
	endpoint *url.URL
	prefix   string
	region   string
	bucket   string
	access   string
	secret   string
	client   *http.Client
}

func NewS3ParquetStore(localDir string, cfg S3Config) (*S3ParquetStore, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("logstore: s3 bucket is required")
	}
	if strings.TrimSpace(cfg.AccessKey) == "" {
		return nil, errors.New("logstore: s3 access key is required")
	}
	if strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, errors.New("logstore: s3 secret key is required")
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = s3DefaultRegion
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("logstore: invalid s3 endpoint %q", endpoint)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("logstore: unsupported s3 endpoint scheme %q", parsed.Scheme)
	}

	local, err := NewParquetStore(localDir)
	if err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: s3DefaultTimeout}
	}

	return &S3ParquetStore{
		local:    local,
		endpoint: parsed,
		prefix:   strings.Trim(cfg.Prefix, "/"),
		region:   region,
		bucket:   cfg.Bucket,
		access:   cfg.AccessKey,
		secret:   cfg.SecretKey,
		client:   client,
	}, nil
}

func (s *S3ParquetStore) Driver() string { return DriverS3Parquet }

func (s *S3ParquetStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	files, err := s.local.appendAndListFiles(ctx, workspaceID, events)
	if err != nil {
		return err
	}
	for _, file := range files {
		key := file.WorkspaceID + "/dt=" + file.Date + "/" + filepath.Base(file.Path)
		if s.prefix != "" {
			key = s.prefix + "/" + key
		}
		if err := s.upload(ctx, key, file.Data); err != nil {
			return err
		}
	}
	return nil
}

func (s *S3ParquetStore) upload(ctx context.Context, key string, body []byte) error {
	u := *s.endpoint
	fullPath := path.Join("/", strings.TrimSuffix(s.endpoint.Path, "/"), s.bucket, key)
	if fullPath == "" {
		fullPath = "/"
	}
	u.Path = fullPath
	u.RawPath = awsURIEncode(fullPath, false)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("logstore: build s3 request: %w", err)
	}
	req.Header.Set("Content-Type", "application/vnd.apache.parquet")
	signS3Request(req, body, s.access, s.secret, s.region, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("logstore: s3 upload: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("logstore: s3 upload %s returned %s: %s", key, resp.Status, strings.TrimSpace(string(detail)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func (s *S3ParquetStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	result, err := s.local.Query(ctx, workspaceID, q)
	if err != nil {
		return result, err
	}
	result.Stats.Driver = DriverS3Parquet
	return result, nil
}

func (s *S3ParquetStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	stats, err := s.local.Stats(ctx, workspaceID)
	if err != nil {
		return stats, err
	}
	stats.Driver = DriverS3Parquet
	return stats, nil
}

func (s *S3ParquetStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	return s.local.Prune(ctx, retentionDays)
}

func (s *S3ParquetStore) Close() error { return s.local.Close() }

func signS3Request(req *http.Request, body []byte, accessKey, secretKey, region string, now time.Time) {
	payloadHash := sha256Hex(body)
	dateTime := now.UTC().Format("20060102T150405Z")
	date := now.UTC().Format("20060102")

	req.Header.Set("X-Amz-Date", dateTime)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := awsURIEncode(req.URL.Path, false)
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	canonicalHeaders := ""
	signedHeaders := ""
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		canonicalHeaders = "content-type:" + ct + "\n"
		signedHeaders = "content-type;"
	}
	canonicalHeaders += "host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + dateTime + "\n"
	signedHeaders += "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQueryString(req.URL),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := date + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + dateTime + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))

	key := hmacSHA256([]byte("AWS4"+secretKey), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, stringToSign))

	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func awsURIEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func canonicalQueryString(u *url.URL) string {
	type pair struct{ key, value string }
	pairs := make([]pair, 0)
	for key, values := range u.Query() {
		encodedKey := awsURIEncode(key, true)
		if len(values) == 0 {
			pairs = append(pairs, pair{key: encodedKey})
			continue
		}
		for _, value := range values {
			pairs = append(pairs, pair{key: encodedKey, value: awsURIEncode(value, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key == pairs[j].key {
			return pairs[i].value < pairs[j].value
		}
		return pairs[i].key < pairs[j].key
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.value)
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
