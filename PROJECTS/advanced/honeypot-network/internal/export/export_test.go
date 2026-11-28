/*
©AngelaMos | 2026
export_test.go
*/

package export

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func testEvent() *types.Event {
	return &types.Event{
		ID:          "e1",
		SessionID:   "s1",
		SensorID:    "hive-01",
		Timestamp:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		ServiceType: types.ServiceSSH,
		EventType:   types.EventCommand,
		SourceIP:    "203.0.113.9",
		SourcePort:  40000,
		DestPort:    2222,
		Protocol:    types.ProtocolTCP,
		ServiceData: json.RawMessage(`{"command":"wget http://x/y"}`),
	}
}

func decode(t *testing.T, d Doc) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(d.Body, &m))
	return m
}

func sub(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

// ---- ECS ----

func TestECSNormalEventIsKindEvent(t *testing.T) {
	docs := BuildECS(testEvent(), nil, nil, false)
	require.Len(t, docs, 1)
	assert.Equal(t, "e1", docs[0].ID)

	m := decode(t, docs[0])
	assert.Equal(t, "event", sub(m, "event")["kind"])
	assert.Equal(t, "203.0.113.9", sub(m, "source")["ip"])
	assert.Equal(t, "hive-01", sub(m, "observer")["name"])
	assert.NotNil(t, sub(m, "process"))
}

func TestECSDetectionBecomesAlertDoc(t *testing.T) {
	dets := []*types.MITREDetection{
		{TechniqueID: "T1059.004", Tactic: "execution"},
	}
	docs := BuildECS(testEvent(), dets, mitre.NewIndex(), false)
	require.Len(t, docs, 2)
	assert.Equal(t, "e1:T1059.004", docs[1].ID)

	m := decode(t, docs[1])
	assert.Equal(t, "alert", sub(m, "event")["kind"])

	threat := sub(m, "threat")
	assert.Equal(t, "MITRE ATT&CK", threat["framework"])
	tech := sub(threat, "technique")
	assert.Equal(t, []any{"T1059"}, tech["id"])
	assert.Equal(t, []any{"T1059.004"}, sub(tech, "subtechnique")["id"])
	assert.Equal(t, []any{"Execution"}, sub(threat, "tactic")["name"])
}

func TestECSOmitsInvalidIPAndEmptyGeo(t *testing.T) {
	ev := testEvent()
	ev.SourceIP = "not-an-ip"
	ev.Geo = &types.GeoInfo{}

	m := decode(t, BuildECS(ev, nil, nil, false)[0])
	src := sub(m, "source")
	assert.NotContains(t, src, "ip")
	assert.NotContains(t, src, "geo")
}

func TestECSRedactsPasswordByDefault(t *testing.T) {
	ev := testEvent()
	ev.ServiceData = json.RawMessage(
		`{"username":"root","password":"hunter2"}`,
	)

	redacted := BuildECS(ev, nil, nil, false)[0]
	assert.NotContains(t, string(redacted.Body), "hunter2")

	kept := BuildECS(ev, nil, nil, true)[0]
	assert.Contains(t, string(kept.Body), "hunter2")
}

// ---- CEF ----

func TestCEFEscaping(t *testing.T) {
	assert.Equal(t, `a\|b\\c`, cefHeaderEsc(`a|b\c`))

	ev := testEvent()
	ev.ServiceData = json.RawMessage(`{"command":"a=b"}`)
	line := BuildCEF(ev, nil, false, 0)

	assert.True(t, strings.HasPrefix(line, "CEF:0|"))
	assert.Contains(t, line, `msg={"command":"a\=b"}`)
	assert.Contains(t, line, "src=203.0.113.9")
}

func TestCEFTruncatesToBudget(t *testing.T) {
	ev := testEvent()
	ev.ServiceData = json.RawMessage(
		`{"command":"` + strings.Repeat("é=", 3000) + `"}`,
	)

	line := BuildCEF(ev, nil, false, 900)
	assert.LessOrEqual(t, len(line), 900)
	assert.True(t, utf8.ValidString(line))
	assert.True(t, strings.HasSuffix(line, "..."))
}

func TestTruncateEscapedNeverLeavesDanglingBackslash(t *testing.T) {
	assert.Equal(t, "abcd...", truncateEscaped(`abcd\=efg`, 8))
	assert.Equal(t, "short", truncateEscaped("short", 10))
}

// ---- syslog ----

func TestSyslogCEFLineWithinLimit(t *testing.T) {
	f := &syslogFormatter{
		facility: 16, hostname: "h", app: "hive",
		format: config.ExportFormatCEF, maxBytes: 1023, frame: true,
	}
	ev := testEvent()
	ev.ServiceData = json.RawMessage(
		`{"command":"` + strings.Repeat("A", 5000) + `"}`,
	)

	line := string(f.Format(ev, nil))
	assert.True(t, strings.HasPrefix(line, "<133>1 "))
	assert.LessOrEqual(t, len(line), 1023)
	assert.True(t, strings.HasSuffix(line, "\n"))
	assert.Equal(t, 1, strings.Count(line, "\n"))
}

func TestSyslogStructuredDataEscaping(t *testing.T) {
	f := &syslogFormatter{
		facility: 16, hostname: "h", app: "hive",
		format: config.ExportFormatRFC5424, maxBytes: 1023,
	}
	ev := testEvent()
	ev.SensorID = "a\"b]c\\"

	line := string(f.Format(ev, nil))
	assert.Contains(t, line, `sensor="a\"b\]c\\"`)
	assert.LessOrEqual(t, len(line), 1023)
}

// ---- Elasticsearch bulk ----

func TestBulkPartialFailureRetriesOnlyRetryableItems(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
	)
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, string(b))
			n := len(bodies)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				fmt.Fprint(w, `{"errors":true,"items":[`+
					`{"create":{"status":201}},`+
					`{"create":{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"queue full"}}},`+
					`{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad ip"}}},`+
					`{"create":{"status":409}}]}`)
				return
			}
			fmt.Fprint(w, `{"errors":false}`)
		},
	))
	defer srv.Close()

	cfg := config.Default()
	cfg.Export.Elastic.URL = srv.URL
	s, err := NewElasticSink(cfg, nil, zerolog.Nop())
	require.NoError(t, err)
	s.backoffs = []time.Duration{time.Millisecond, time.Millisecond}

	s.flush(context.Background(), []bulkItem{
		{index: "i", id: "a", body: []byte(`{"x":1}`)},
		{index: "i", id: "b", body: []byte(`{"x":2}`)},
		{index: "i", id: "c", body: []byte(`{"x":3}`)},
		{index: "i", id: "d", body: []byte(`{"x":4}`)},
	})

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, bodies, 2)

	retryLines := strings.Split(strings.TrimSpace(bodies[1]), "\n")
	assert.Len(t, retryLines, 2)
	assert.Contains(t, retryLines[0], `"_id":"b"`)

	st := s.Stats()
	assert.Equal(t, uint64(3), st.Sent)   // a, d (409), b on retry
	assert.Equal(t, uint64(1), st.Failed) // c (400) dropped
}

// ---- non-blocking ----

func TestSubmitNeverBlocksWhenQueueFull(t *testing.T) {
	cfg := config.Default()
	cfg.Export.QueueSize = 10
	cfg.Export.Elastic.URL = "http://127.0.0.1:1"
	s, err := NewElasticSink(cfg, nil, zerolog.Nop())
	require.NoError(t, err)

	ev := testEvent()
	start := time.Now()
	for range 10000 {
		s.Submit(ev, nil)
	}

	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Equal(t, uint64(9990), s.Stats().Dropped)
}

func BenchmarkBuildECS(b *testing.B) {
	ev := testEvent()
	for b.Loop() {
		BuildECS(ev, nil, nil, false)
	}
}

func BenchmarkBuildCEF(b *testing.B) {
	ev := testEvent()
	for b.Loop() {
		BuildCEF(ev, nil, false, 900)
	}
}