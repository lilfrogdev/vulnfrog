package logstore

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	clickHouseDefaultDB      = "default"
	clickHouseTable          = "vulnfrog_security_logs"
	clickHouseDefaultTimeout = 30 * time.Second
	clickHouseTimestampFmt   = "2006-01-02 15:04:05.000"
)

var clickHouseDBPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

type ClickHouseConfig struct {
	URL           string
	Database      string
	User          string
	Password      string
	Timeout       time.Duration
	MaxInsertRows int
	HTTPClient    *http.Client
	TLSMinVersion uint16
}

type ClickHouseStore struct {
	baseURL       url.URL
	statsMu       sync.Mutex
	statsCache    map[string]clickHouseCachedStats
	generation    uint64
	db            string
	user          string
	pass          string
	client        *http.Client
	maxInsertRows int

	schemaMu    sync.Mutex
	schemaReady bool
}

type clickHouseCachedStats struct {
	stats   models.LogStoreStats
	expires time.Time
}

func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newLogHTTPTransport(tlsMinVersion uint16) *http.Transport {
	t := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		t = base.Clone()
	}
	t.MaxIdleConns = 32
	t.MaxIdleConnsPerHost = 16
	t.IdleConnTimeout = 90 * time.Second
	t.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(tlsMinVersion)
	return t
}

func withLogClientPolicy(client *http.Client, tlsMinVersion uint16) *http.Client {
	if client == nil {
		return nil
	}
	clone := *client
	clone.CheckRedirect = noRedirects
	if tlsMinVersion != 0 {
		floor := netutil.ClientTLSConfigWithMinVersion(tlsMinVersion)
		switch tr := clone.Transport.(type) {
		case nil:
			clone.Transport = newLogHTTPTransport(tlsMinVersion)
		case *http.Transport:
			trClone := tr.Clone()
			if trClone.TLSClientConfig == nil {
				trClone.TLSClientConfig = floor
			} else {
				tlsCfg := trClone.TLSClientConfig.Clone()
				if tlsCfg.MinVersion < floor.MinVersion {
					tlsCfg.MinVersion = floor.MinVersion
				}
				trClone.TLSClientConfig = tlsCfg
			}
			clone.Transport = trClone
		}
	}
	return &clone
}

func newLogHTTPClient(timeout time.Duration, tlsMinVersion uint16) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     newLogHTTPTransport(tlsMinVersion),
		CheckRedirect: noRedirects,
	}
}

func (c *ClickHouseStore) invalidateStats(ws string) {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	c.generation++
	if ws == "" {
		clear(c.statsCache)
	} else {
		delete(c.statsCache, ws)
	}
}

func NewClickHouseStore(cfg ClickHouseConfig) (*ClickHouseStore, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, errors.New("logstore: clickhouse url is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("logstore: invalid clickhouse url %q", rawURL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("logstore: unsupported clickhouse url scheme %q", parsed.Scheme)
	}

	db := cmp.Or(strings.TrimSpace(cfg.Database), clickHouseDefaultDB)
	if !clickHouseDBPattern.MatchString(db) {
		return nil, fmt.Errorf("logstore: invalid clickhouse database %q", db)
	}

	if cfg.Timeout < 0 {
		return nil, errors.New("logstore: clickhouse timeout must be >= 0")
	}
	if cfg.MaxInsertRows < 0 || cfg.MaxInsertRows > 10000 {
		return nil, fmt.Errorf("logstore: clickhouse max_insert_rows must be in 0..10000, got %d", cfg.MaxInsertRows)
	}
	timeout := cmp.Or(cfg.Timeout, clickHouseDefaultTimeout)
	client := withLogClientPolicy(cfg.HTTPClient, cfg.TLSMinVersion)
	if client == nil {
		client = newLogHTTPClient(timeout, cfg.TLSMinVersion)
	}

	return &ClickHouseStore{
		baseURL: *parsed, statsCache: make(map[string]clickHouseCachedStats),
		db:            db,
		user:          cfg.User,
		pass:          cfg.Password,
		client:        client,
		maxInsertRows: cfg.MaxInsertRows,
	}, nil
}

func (c *ClickHouseStore) Driver() string { return DriverClickHouse }

func (c *ClickHouseStore) qualifiedTable() string {
	return c.db + "." + clickHouseTable
}

func (c *ClickHouseStore) EnsureSchema(ctx context.Context) error {
	c.schemaMu.Lock()
	defer c.schemaMu.Unlock()
	if c.schemaReady {
		return nil
	}

	query := `CREATE TABLE IF NOT EXISTS ` + c.qualifiedTable() + ` (
		id String,
		workspace_id String,
		host_id String,
		hostname String,
		timestamp DateTime64(3, 'UTC'),
		source String,
		category String,
		severity String,
		actor String,
		src_ip String,
		process String,
		message String,
		fields_json String
	) ENGINE = MergeTree()
	PARTITION BY toYYYYMM(timestamp)
	ORDER BY (workspace_id, timestamp, host_id, id)`
	if _, err := c.post(ctx, query, nil, nil); err != nil {
		return err
	}
	c.schemaReady = true
	return nil
}

func (c *ClickHouseStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	if err := c.EnsureSchema(ctx); err != nil {
		return err
	}
	// Chunks commit sequentially, so a mid-batch failure leaves earlier chunks committed.
	if c.maxInsertRows > 0 && len(events) > c.maxInsertRows {
		for start := 0; start < len(events); start += c.maxInsertRows {
			end := min(start+c.maxInsertRows, len(events))
			if err := c.appendBatch(ctx, workspaceID, events[start:end]); err != nil {
				return err
			}
		}
		return nil
	}
	return c.appendBatch(ctx, workspaceID, events)
}

func (c *ClickHouseStore) appendBatch(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	now := time.Now().UTC()
	for _, evt := range events {
		if evt.Timestamp.IsZero() {
			evt.Timestamp = now
		}
		evt.WorkspaceID = workspaceID
		if evt.ID == "" {
			evt.ID = id.New("log")
		}
		row := clickHouseLogRow{
			ID:          evt.ID,
			WorkspaceID: workspaceID,
			HostID:      evt.HostID,
			Hostname:    evt.Hostname,
			Timestamp:   evt.Timestamp.UTC().Format(clickHouseTimestampFmt),
			Source:      evt.Source,
			Category:    evt.Category,
			Severity:    string(evt.Severity),
			Actor:       evt.Actor,
			SrcIP:       evt.SrcIP,
			Process:     evt.Process,
			Message:     evt.Message,
			FieldsJSON:  "{}",
		}
		if len(evt.Fields) > 0 {
			if b, err := json.Marshal(evt.Fields); err == nil {
				row.FieldsJSON = string(b)
			}
		}
		if err := encoder.Encode(row); err != nil {
			return fmt.Errorf("logstore: encode clickhouse row: %w", err)
		}
	}

	insert := "INSERT INTO " + c.qualifiedTable() + " FORMAT JSONEachRow"
	params := url.Values{}
	params.Set("query", insert)
	_, err := c.post(ctx, "", params, body.Bytes())
	c.invalidateStats(workspaceID)
	return err
}

func (c *ClickHouseStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	result := models.LogQueryResult{Events: []models.SecurityLogEvent{}}
	cursorTS, cursorID, err := ParseCursor(q.Cursor)
	if err != nil {
		return result, err
	}
	if err := validateWorkspaceID(workspaceID); err != nil {
		return result, err
	}
	if err := c.EnsureSchema(ctx); err != nil {
		return result, err
	}

	limit := q.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	params := url.Values{}
	params.Set("param_ws", workspaceID)
	params.Set("param_limit", strconv.Itoa(limit+1))

	conditions := []string{"workspace_id = {ws:String}"}
	if q.HostID != "" {
		conditions = append(conditions, "host_id = {host_id:String}")
		params.Set("param_host_id", q.HostID)
	}
	if q.Source != "" {
		conditions = append(conditions, "lower(source) = lower({source:String})")
		params.Set("param_source", q.Source)
	}
	if q.ExcludeSource != "" {
		conditions = append(conditions, "lower(source) != lower({exclude_source:String})")
		params.Set("param_exclude_source", q.ExcludeSource)
	}
	if q.Category != "" {
		conditions = append(conditions, "lower(category) = lower({category:String})")
		params.Set("param_category", q.Category)
	}
	if q.Severity != "" {
		conditions = append(conditions, "lower(severity) = lower({severity:String})")
		params.Set("param_severity", string(q.Severity))
	}
	if actor := strings.TrimSpace(q.Actor); actor != "" {
		conditions = append(conditions, "(positionCaseInsensitive(actor, {actor:String}) > 0 OR positionCaseInsensitive(JSONExtractString(fields_json, 'client_id'), {actor:String}) > 0 OR positionCaseInsensitive(JSONExtractString(fields_json, 'actor_id'), {actor:String}) > 0)")
		params.Set("param_actor", actor)
	}
	if !q.Since.IsZero() {
		conditions = append(conditions, "timestamp >= toDateTime64({since:String}, 3, 'UTC')")
		params.Set("param_since", q.Since.UTC().Format(clickHouseTimestampFmt))
	}
	if !q.Until.IsZero() {
		conditions = append(conditions, "timestamp <= toDateTime64({until:String}, 3, 'UTC')")
		params.Set("param_until", q.Until.UTC().Format(clickHouseTimestampFmt))
	}
	if q.Query != "" {
		conditions = append(conditions, `positionCaseInsensitive(concat_ws(' ', message, actor, src_ip, process, hostname, category, source, fields_json), {q:String}) > 0`)
		params.Set("param_q", q.Query)
	}

	if !cursorTS.IsZero() {
		params.Set("param_cursor_ts", cursorTS.UTC().Format(clickHouseTimestampFmt))
		predicate := "timestamp < toDateTime64({cursor_ts:String}, 3, 'UTC')"
		if cursorID != "" {
			params.Set("param_cursor_id", cursorID)
			predicate = "(" + predicate + " OR (timestamp = toDateTime64({cursor_ts:String}, 3, 'UTC') AND id < {cursor_id:String}))"
		}
		conditions = append(conditions, predicate)
	}
	scope := c.qualifiedTable() + " WHERE " + strings.Join(conditions, " AND ")
	query := "SELECT id, workspace_id, host_id, hostname, timestamp, source, category, severity, actor, src_ip, process, message, fields_json FROM " +
		scope + " ORDER BY timestamp DESC, id DESC LIMIT {limit:UInt64} FORMAT JSONEachRow"

	events := make([]models.SecurityLogEvent, 0)
	err = c.stream(ctx, query, params, nil, func(line []byte) error {
		var row clickHouseLogRow
		if err := json.Unmarshal(line, &row); err != nil {
			return fmt.Errorf("logstore: decode clickhouse row: %w", err)
		}
		if row.WorkspaceID == workspaceID {
			events = append(events, row.event())
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	result.MatchedCount = len(events)
	if len(events) > limit {
		result.Truncated = true
		events = events[:limit]
		last := events[limit-1]
		result.NextCursor = EncodeCursor(last.Timestamp, last.ID)
		var count struct {
			Matched *flexInt64 `json:"matched_count"`
		}
		raw, err := c.post(ctx, "SELECT count() AS matched_count FROM "+scope+" FORMAT JSONEachRow", params, nil)
		if err != nil || json.Unmarshal(raw, &count) != nil || count.Matched == nil {
			result.Partial = true
			result.Warnings = append(result.Warnings, "unable to determine exact matched_count")
			result.MatchedCount = len(events)
		} else {
			result.MatchedCount = int(*count.Matched)
			if result.MatchedCount < len(events) {
				result.MatchedCount = len(events)
			}
		}
	}
	result.ScannedCount = len(events)
	stats, err := c.Stats(ctx, workspaceID)
	if err != nil {
		result.Partial = true
		result.Warnings = append(result.Warnings, "log store stats unavailable")
		stats = models.LogStoreStats{Driver: DriverClickHouse}
	}
	result.Events = events
	result.ReturnedCount = len(events)
	result.Total = result.MatchedCount
	result.Stats = stats
	return result, nil
}

func (c *ClickHouseStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	stats := models.LogStoreStats{Driver: DriverClickHouse}
	if err := validateWorkspaceID(workspaceID); err != nil {
		return stats, err
	}
	if err := c.EnsureSchema(ctx); err != nil {
		return stats, err
	}

	c.statsMu.Lock()
	entry, ok := c.statsCache[workspaceID]
	fresh := ok && time.Now().Before(entry.expires)
	generation := c.generation
	c.statsMu.Unlock()
	if fresh {
		return cloneStats(entry.stats), nil
	}
	query := "SELECT count() AS total_events, uniqExact(toDate(timestamp)) AS partition_count, min(timestamp) AS oldest, max(timestamp) AS newest FROM " +
		c.qualifiedTable() + " WHERE workspace_id = {ws:String} FORMAT JSONEachRow"
	params := url.Values{}
	params.Set("param_ws", workspaceID)

	raw, err := c.post(ctx, query, params, nil)
	if err != nil {
		return stats, err
	}

	line := strings.TrimSpace(string(raw))
	if line == "" {
		return stats, nil
	}
	var row clickHouseStatsRow
	if err := json.Unmarshal([]byte(line), &row); err != nil {
		return stats, fmt.Errorf("logstore: decode clickhouse stats: %w", err)
	}
	stats.TotalEvents = int64(row.TotalEvents)
	stats.PartitionCount = int(row.PartitionCount)
	if stats.TotalEvents > 0 {
		if ts, ok := parseClickHouseTime(row.Oldest); ok {
			stats.OldestTimestamp = &ts
		}
		if ts, ok := parseClickHouseTime(row.Newest); ok {
			stats.NewestTimestamp = &ts
		}
	}
	c.statsMu.Lock()
	if generation == c.generation {
		if len(c.statsCache) >= 256 {
			clear(c.statsCache)
		}
		c.statsCache[workspaceID] = clickHouseCachedStats{cloneStats(stats), time.Now().Add(30 * time.Second)}
	}
	c.statsMu.Unlock()
	return stats, nil
}

func (c *ClickHouseStore) ScanAuditEvents(ctx context.Context, workspaceID string, visit func(models.SecurityLogEvent) error) (partial bool, warnings []string, err error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return false, nil, err
	}
	if err := c.EnsureSchema(ctx); err != nil {
		return false, nil, err
	}
	params := url.Values{}
	params.Set("param_ws", workspaceID)
	query := "SELECT id, workspace_id, host_id, hostname, timestamp, source, category, severity, actor, src_ip, process, message, fields_json FROM " +
		c.qualifiedTable() + " WHERE workspace_id = {ws:String} AND lower(source) = 'audit' ORDER BY timestamp DESC, id DESC FORMAT JSONEachRow"
	err = c.stream(ctx, query, params, nil, func(line []byte) error {
		var row clickHouseLogRow
		if err := json.Unmarshal(line, &row); err != nil {
			return fmt.Errorf("logstore: decode clickhouse row: %w", err)
		}
		return visit(row.event())
	})
	return false, nil, err
}

func (c *ClickHouseStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	maxDays := int(now.Sub(time.Unix(0, 0).UTC()) / (24 * time.Hour))
	cutoff := time.Unix(0, 0).UTC()
	if retentionDays < maxDays {
		cutoff = now.AddDate(0, 0, -retentionDays).Truncate(time.Millisecond)
	}
	res, err := c.PruneBefore(ctx, cutoff)
	return res.Deleted, err
}

func (c *ClickHouseStore) PruneBefore(ctx context.Context, cutoff time.Time) (PruneBeforeResult, error) {
	cutoff = cutoff.UTC().Truncate(time.Millisecond)
	result := PruneBeforeResult{Cutoff: cutoff}
	if err := c.EnsureSchema(ctx); err != nil {
		return result, err
	}
	query := "ALTER TABLE " + c.qualifiedTable() + " DELETE WHERE timestamp < toDateTime64({cutoff:String}, 3, 'UTC')"
	params := url.Values{}
	params.Set("param_cutoff", cutoff.Format(clickHouseTimestampFmt))
	params.Set("mutations_sync", "1")
	defer c.invalidateStats("")
	if _, err := c.post(ctx, query, params, nil); err != nil {
		return result, err
	}
	return result, nil
}

func (c *ClickHouseStore) Close() error { return nil }

func (c *ClickHouseStore) post(ctx context.Context, query string, params url.Values, body []byte) ([]byte, error) {
	var data []byte
	err := c.stream(ctx, query, params, body, func(line []byte) error {
		if data != nil {
			return errors.New("logstore: unexpected additional clickhouse row")
		}
		data = bytes.Clone(line)
		return nil
	})
	return data, err
}

func (c *ClickHouseStore) stream(ctx context.Context, query string, params url.Values, body []byte, visit func([]byte) error) error {
	u := c.baseURL
	if params != nil {
		q := u.Query()
		for key, values := range params {
			for _, value := range values {
				q.Set(key, value)
			}
		}
		u.RawQuery = q.Encode()
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = strings.NewReader(query)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), reader)
	if err != nil {
		return fmt.Errorf("logstore: build clickhouse request: %w", err)
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if c.user != "" {
		req.Header.Set("X-ClickHouse-User", c.user)
		req.Header.Set("X-ClickHouse-Key", c.pass)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("logstore: clickhouse request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		detail := strings.TrimSpace(string(data))
		return fmt.Errorf("logstore: clickhouse returned %s: %s", resp.Status, detail[:min(len(detail), 512)])
	}
	const maxResponse = 256 << 20
	limited := &io.LimitedReader{R: resp.Body, N: maxResponse + 1}
	br := bufio.NewReaderSize(limited, 64<<10)
	for {
		rawLine, err := br.ReadBytes('\n')
		if len(rawLine) > 0 {
			if limited.N == 0 {
				return errors.New("logstore: clickhouse response too large")
			}
			line := bytes.TrimSpace(rawLine)
			if len(line) > 0 {
				if verr := visit(line); verr != nil {
					return verr
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if limited.N == 0 {
		return errors.New("logstore: clickhouse response too large")
	}
	return nil
}

type clickHouseLogRow struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspace_id"`
	HostID      string `json:"host_id"`
	Hostname    string `json:"hostname"`
	Timestamp   string `json:"timestamp"`
	Source      string `json:"source"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Actor       string `json:"actor"`
	SrcIP       string `json:"src_ip"`
	Process     string `json:"process"`
	Message     string `json:"message"`
	FieldsJSON  string `json:"fields_json"`
}

func (r clickHouseLogRow) event() models.SecurityLogEvent {
	evt := models.SecurityLogEvent{
		ID:          r.ID,
		WorkspaceID: r.WorkspaceID,
		HostID:      r.HostID,
		Hostname:    r.Hostname,
		Source:      r.Source,
		Category:    r.Category,
		Severity:    models.Severity(r.Severity),
		Actor:       r.Actor,
		SrcIP:       r.SrcIP,
		Process:     r.Process,
		Message:     r.Message,
	}
	if ts, ok := parseClickHouseTime(r.Timestamp); ok {
		evt.Timestamp = ts
	}
	if hasFields(r.FieldsJSON) {
		fields := make(map[string]string)
		if err := json.Unmarshal([]byte(r.FieldsJSON), &fields); err == nil && len(fields) > 0 {
			evt.Fields = fields
		}
	}
	return evt
}

type clickHouseStatsRow struct {
	TotalEvents    flexInt64 `json:"total_events"`
	PartitionCount flexInt64 `json:"partition_count"`
	Oldest         string    `json:"oldest"`
	Newest         string    `json:"newest"`
}

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	s := strings.Trim(strings.TrimSpace(string(data)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

func parseClickHouseTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value == "null" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		clickHouseTimestampFmt,
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
	} {
		if ts, err := time.Parse(layout, value); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}
