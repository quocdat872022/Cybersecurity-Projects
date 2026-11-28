/*
©AngelaMos | 2026
elastic.go

Elasticsearch bulk sink for ECS documents

Batches documents and POSTs them to /_bulk using the "create"
action with deterministic _ids (works for indices and data streams,
and makes redelivery idempotent). The bulk API returns HTTP 200 even
when individual items fail, so the response is parsed per item:
429 and 5xx items are retried, 409 (already indexed) counts as
success, and other 4xx items (mapping errors) are dropped and logged
instead of poisoning the batch.
*/

package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	maxBulkBytes   = 5 << 20
	maxRespBytes   = 16 << 20
	bulkFilterPath = "?filter_path=errors,items.*.status,items.*.error"
)

type bulkItem struct {
	index string
	id    string
	body  []byte
}

type bulkResult struct {
	Status int `json:"status"`
	Error  *struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	} `json:"error"`
}

type bulkResponse struct {
	Errors bool                    `json:"errors"`
	Items  []map[string]bulkResult `json:"items"`
}

type ElasticSink struct {
	cfg            config.ElasticExportConfig
	includeSecrets bool
	lookup         TechniqueLookup
	client         *http.Client
	endpoint       string
	queue          chan bulkItem
	backoffs       []time.Duration
	logger         zerolog.Logger

	sent, dropped, failed atomic.Uint64
}

func NewElasticSink(
	cfg *config.Config,
	lookup TechniqueLookup,
	logger zerolog.Logger,
) (*ElasticSink, error) {
	ec := cfg.Export.Elastic

	u, err := url.Parse(ec.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" {
		return nil, fmt.Errorf(
			"export elastic url must be http(s)://host[:port], got %q",
			ec.URL,
		)
	}
	if ec.Index == "" {
		ec.Index = config.DefaultExportIndex
	}
	if ec.Index != strings.ToLower(ec.Index) {
		return nil, fmt.Errorf(
			"export elastic index must be lowercase, got %q", ec.Index,
		)
	}
	if ec.BatchSize <= 0 {
		ec.BatchSize = config.DefaultExportBatchSize
	}
	if ec.FlushInterval <= 0 {
		ec.FlushInterval = config.DefaultExportFlushInterval
	}
	if ec.Timeout <= 0 {
		ec.Timeout = config.DefaultExportTimeout
	}
	queue := cfg.Export.QueueSize
	if queue <= 0 {
		queue = config.DefaultExportQueueSize
	}

	return &ElasticSink{
		cfg:            ec,
		includeSecrets: cfg.Export.IncludePasswords,
		lookup:         lookup,
		client:         &http.Client{Timeout: ec.Timeout},
		endpoint: strings.TrimRight(ec.URL, "/") +
			"/_bulk" + bulkFilterPath,
		queue: make(chan bulkItem, queue),
		backoffs: []time.Duration{
			time.Second, 2 * time.Second,
			4 * time.Second, 8 * time.Second,
		},
		logger: logger.With().Str("sink", "elastic").Logger(),
	}, nil
}

func (s *ElasticSink) Name() string { return "elastic" }

func (s *ElasticSink) Stats() SinkStats {
	return SinkStats{
		Sent: s.sent.Load(), Dropped: s.dropped.Load(),
		Failed: s.failed.Load(),
	}
}

func (s *ElasticSink) indexFor(t time.Time) string {
	if s.cfg.DataStream {
		return s.cfg.Index
	}
	return s.cfg.Index + "-" + t.UTC().Format("2006.01.02")
}

func (s *ElasticSink) Submit(
	ev *types.Event, dets []*types.MITREDetection,
) {
	// Overloaded: don't burn CPU formatting documents we would drop.
	if len(s.queue) == cap(s.queue) {
		s.dropped.Add(1)
		return
	}

	for _, d := range BuildECS(ev, dets, s.lookup, s.includeSecrets) {
		it := bulkItem{
			index: s.indexFor(d.Time), id: d.ID, body: d.Body,
		}
		select {
		case s.queue <- it:
		default:
			s.dropped.Add(1)
		}
	}
}

func (s *ElasticSink) Run(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([]bulkItem, 0, s.cfg.BatchSize)
	size := 0

	flush := func(fctx context.Context) {
		if len(batch) == 0 {
			return
		}
		s.flush(fctx, batch)
		batch = batch[:0]
		size = 0
	}

	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(
				context.Background(), 5*time.Second,
			)
			defer cancel()
			for {
				select {
				case it := <-s.queue:
					batch = append(batch, it)
					if len(batch) >= s.cfg.BatchSize {
						flush(sctx)
					}
				default:
					flush(sctx)
					return
				}
			}

		case it := <-s.queue:
			batch = append(batch, it)
			size += len(it.body)
			if len(batch) >= s.cfg.BatchSize || size >= maxBulkBytes {
				flush(ctx)
			}

		case <-ticker.C:
			flush(ctx)
		}
	}
}

// flush sends items and keeps retrying only what failed retryably.
func (s *ElasticSink) flush(ctx context.Context, items []bulkItem) {
	pending := items
	for attempt := 0; ; attempt++ {
		pending = s.sendBulk(ctx, pending)
		if len(pending) == 0 {
			return
		}
		if attempt >= len(s.backoffs) ||
			!sleepCtx(ctx, s.backoffs[attempt]) {
			s.failed.Add(uint64(len(pending)))
			s.logger.Error().
				Int("docs", len(pending)).
				Msg("dropping documents after retries")
			return
		}
	}
}

func buildBulkBody(items []bulkItem) []byte {
	var buf bytes.Buffer
	for _, it := range items {
		meta := map[string]string{"_index": it.index}
		if it.id != "" {
			meta["_id"] = it.id
		}
		line, _ := json.Marshal(
			map[string]map[string]string{"create": meta},
		)
		buf.Write(line)
		buf.WriteByte('\n')
		buf.Write(it.body)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// sendBulk returns the items that should be retried.
func (s *ElasticSink) sendBulk(
	ctx context.Context, items []bulkItem,
) []bulkItem {
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, s.endpoint,
		bytes.NewReader(buildBulkBody(items)),
	)
	if err != nil {
		s.failed.Add(uint64(len(items)))
		return nil
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	switch {
	case s.cfg.APIKey != "":
		req.Header.Set("Authorization", "ApiKey "+s.cfg.APIKey)
	case s.cfg.Username != "":
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.logger.Warn().Err(err).Msg("bulk request failed")
		return items
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))

	switch {
	case resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= 500:
		s.logger.Warn().
			Int("status", resp.StatusCode).
			Msg("bulk request rejected, will retry")
		return items
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		s.failed.Add(uint64(len(items)))
		snippet := string(data)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		s.logger.Error().
			Int("status", resp.StatusCode).
			Str("body", snippet).
			Msg("bulk request failed permanently")
		return nil
	}

	var br bulkResponse
	if err := json.Unmarshal(data, &br); err != nil {
		s.logger.Warn().Err(err).Msg("unparseable bulk response")
		s.sent.Add(uint64(len(items)))
		return nil
	}
	if !br.Errors {
		s.sent.Add(uint64(len(items)))
		return nil
	}

	var retry []bulkItem
	for i, entry := range br.Items {
		if i >= len(items) {
			break
		}
		var res bulkResult
		for _, r := range entry {
			res = r
		}
		switch {
		case res.Status >= 200 && res.Status < 300,
			res.Status == http.StatusConflict:
			s.sent.Add(1)
		case res.Status == http.StatusTooManyRequests ||
			res.Status >= 500:
			retry = append(retry, items[i])
		default:
			s.failed.Add(1)
			ev := s.logger.Warn().
				Int("status", res.Status).
				Str("doc_id", items[i].id)
			if res.Error != nil {
				ev = ev.Str("type", res.Error.Type).
					Str("reason", res.Error.Reason)
			}
			ev.Msg("document rejected, not retrying")
		}
	}
	if len(br.Items) < len(items) {
		retry = append(retry, items[len(br.Items):]...)
	}
	return retry
}