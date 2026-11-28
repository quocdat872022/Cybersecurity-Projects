/*
©AngelaMos | 2026
syslog.go

RFC 5424 syslog formatter and UDP/TCP sink

Two payload styles share one header: "cef" wraps a CEF line as the
message (what ArcSight and QRadar expect), "rfc5424" sends a
structured-data element plus a short human-readable message. The
byte budget covers the whole line, header included, so the common
1023-byte collector limit is respected. TCP uses newline framing
(RFC 6587 non-transparent), so every control character is scrubbed
from the payload.
*/

package export

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	// 32473 is the enterprise number reserved for documentation
	// (RFC 5612). Replace with a registered PEN if you have one.
	syslogPEN     = 32473
	syslogTS      = "2006-01-02T15:04:05.000Z"
	syslogMinSize = 480
	sdValueCap    = 64
	maxWriteTries = 3
)

var sdReplacer = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)

func sdEscape(s string) string { return sdReplacer.Replace(s) }

// syslogSeverity maps the 0-10 Hive scale onto RFC 5424 severities.
func syslogSeverity(score int) int {
	switch {
	case score >= 8:
		return 3 // error
	case score >= 5:
		return 4 // warning
	case score >= 3:
		return 5 // notice
	default:
		return 6 // informational
	}
}

type syslogFormatter struct {
	facility       int
	hostname       string
	app            string
	format         string
	maxBytes       int
	includeSecrets bool
	frame          bool // append LF (TCP)
}

func (f *syslogFormatter) Format(
	ev *types.Event, dets []*types.MITREDetection,
) []byte {
	score := severity(ev, dets)

	ts := ev.Timestamp.UTC()
	if ev.Timestamp.IsZero() {
		ts = time.Now().UTC()
	}

	sd := "-"
	if f.format == config.ExportFormatRFC5424 {
		sd = f.structuredData(ev, dets, score)
	}

	prefix := fmt.Sprintf(
		"<%d>1 %s %s %s - %s %s ",
		f.facility*8+syslogSeverity(score),
		ts.Format(syslogTS),
		f.hostname,
		f.app,
		sanitizeToken(ev.EventType.String(), 32),
		sd,
	)

	budget := f.maxBytes - len(prefix)
	if f.frame {
		budget--
	}

	var msg string
	if f.format == config.ExportFormatCEF {
		msg = sanitizeControl(
			BuildCEF(ev, dets, f.includeSecrets, budget),
		)
	} else {
		msg = f.plainMessage(ev, dets, budget)
	}

	line := prefix + msg
	if f.frame {
		line += "\n"
	}
	return []byte(line)
}

func (f *syslogFormatter) structuredData(
	ev *types.Event, dets []*types.MITREDetection, score int,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[hive@%d", syslogPEN)

	param := func(k, v string) {
		if v == "" {
			return
		}
		v = sanitizeControl(truncateUTF8(v, sdValueCap))
		fmt.Fprintf(&b, ` %s="%s"`, k, sdEscape(v))
	}

	param("sensor", ev.SensorID)
	param("session", ev.SessionID)
	param("service", ev.ServiceType.String())
	param("action", ev.EventType.String())
	param("src", ev.SourceIP)
	param("severity", strconv.Itoa(score))
	if len(dets) > 0 {
		ids := make([]string, len(dets))
		for i, d := range dets {
			ids[i] = d.TechniqueID
		}
		param("techniques", strings.Join(ids, ","))
	}

	b.WriteByte(']')
	return b.String()
}

func (f *syslogFormatter) plainMessage(
	ev *types.Event, dets []*types.MITREDetection, budget int,
) string {
	data := dataMap(ev.ServiceData)

	m := fmt.Sprintf(
		"%s %s from %s",
		ev.ServiceType.Label(), ev.EventType.String(), ev.SourceIP,
	)
	if u := str(data, "username"); u != "" {
		m += " user=" + truncateUTF8(u, sdValueCap)
	}
	if len(dets) > 0 {
		ids := make([]string, len(dets))
		for i, d := range dets {
			ids[i] = d.TechniqueID
		}
		m += " techniques=" + strings.Join(ids, ",")
	}
	if raw := serviceDataString(
		ev.ServiceData, data, f.includeSecrets,
	); raw != "" {
		m += " data=" + raw
	}

	return truncateUTF8(sanitizeControl(m), budget)
}

// SyslogSink delivers formatted lines to a collector. A full queue
// drops lines; a dead TCP connection reconnects with backoff.
type SyslogSink struct {
	fmtr    *syslogFormatter
	network string
	addr    string
	queue   chan []byte
	logger  zerolog.Logger

	sent, dropped, failed atomic.Uint64
}

func NewSyslogSink(
	cfg *config.Config, logger zerolog.Logger,
) (*SyslogSink, error) {
	sc := cfg.Export.Syslog
	if sc.Network != "udp" && sc.Network != "tcp" {
		return nil, fmt.Errorf(
			"export syslog network must be udp or tcp, got %q",
			sc.Network,
		)
	}
	if _, _, err := net.SplitHostPort(sc.Addr); err != nil {
		return nil, fmt.Errorf("export syslog addr %q: %w", sc.Addr, err)
	}
	if sc.Format != config.ExportFormatCEF &&
		sc.Format != config.ExportFormatRFC5424 {
		return nil, fmt.Errorf(
			"export syslog format must be cef or rfc5424, got %q",
			sc.Format,
		)
	}
	if sc.Facility < 0 || sc.Facility > 23 {
		return nil, fmt.Errorf(
			"export syslog facility must be 0-23, got %d", sc.Facility,
		)
	}

	maxBytes := sc.MaxBytes
	if maxBytes < syslogMinSize {
		maxBytes = config.DefaultSyslogMaxBytes
	}
	queue := cfg.Export.QueueSize
	if queue <= 0 {
		queue = config.DefaultExportQueueSize
	}

	return &SyslogSink{
		fmtr: &syslogFormatter{
			facility:       sc.Facility,
			hostname:       sanitizeToken(cfg.Sensor.Hostname, 255),
			app:            sanitizeToken(sc.AppName, 48),
			format:         sc.Format,
			maxBytes:       maxBytes,
			includeSecrets: cfg.Export.IncludePasswords,
			frame:          sc.Network == "tcp",
		},
		network: sc.Network,
		addr:    sc.Addr,
		queue:   make(chan []byte, queue),
		logger:  logger.With().Str("sink", "syslog").Logger(),
	}, nil
}

func (s *SyslogSink) Name() string { return "syslog" }

func (s *SyslogSink) Stats() SinkStats {
	return SinkStats{
		Sent: s.sent.Load(), Dropped: s.dropped.Load(),
		Failed: s.failed.Load(),
	}
}

// Submit formats synchronously (so the caller's event is not read
// later from another goroutine) and enqueues without blocking.
func (s *SyslogSink) Submit(
	ev *types.Event, dets []*types.MITREDetection,
) {
	// Overloaded: don't burn CPU formatting lines we would drop.
	if len(s.queue) == cap(s.queue) {
		s.dropped.Add(1)
		return
	}

	line := s.fmtr.Format(ev, dets)
	select {
	case s.queue <- line:
	default:
		s.dropped.Add(1)
	}
}

func (s *SyslogSink) Run(ctx context.Context) {
	var (
		conn     net.Conn
		pending  []byte
		attempts int
		backoff  = time.Second
	)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	for {
		if pending == nil {
			select {
			case <-ctx.Done():
				return
			case pending = <-s.queue:
				attempts = 0
			}
		}

		if conn == nil {
			d := net.Dialer{Timeout: 5 * time.Second}
			c, err := d.DialContext(ctx, s.network, s.addr)
			if err != nil {
				s.logger.Warn().Err(err).
					Str("addr", s.addr).
					Dur("retry_in", backoff).
					Msg("syslog connect failed")
				if !sleepCtx(ctx, backoff) {
					return
				}
				backoff = min(backoff*2, 30*time.Second)
				continue
			}
			conn = c
			backoff = time.Second
		}

		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(pending); err != nil {
			_ = conn.Close()
			conn = nil
			attempts++
			if attempts >= maxWriteTries {
				// Poison line (e.g. oversize datagram): drop it
				// rather than loop forever.
				s.failed.Add(1)
				s.logger.Warn().Err(err).
					Msg("dropping line after repeated write errors")
				pending = nil
			}
			continue
		}

		s.sent.Add(1)
		pending = nil
	}
}