/*
©AngelaMos | 2026
manager.go

Export manager: fans processed events out to SIEM sinks

The event processor calls Export after persistence. Export formats
synchronously and enqueues without blocking, so a slow or dead SIEM
can never back-pressure the processor; overflow is counted and
dropped. Implements types.Service so serve/central run its sinks in
the shared errgroup.
*/

package export

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type SinkStats struct {
	Sent    uint64
	Dropped uint64
	Failed  uint64
}

type Sink interface {
	Name() string
	Submit(ev *types.Event, dets []*types.MITREDetection)
	Run(ctx context.Context)
	Stats() SinkStats
}

type Manager struct {
	sinks       []Sink
	minSeverity int
	logger      zerolog.Logger
}

// New builds the configured sinks. It returns (nil, nil) when export
// is enabled but no destination has an address; callers must check
// for nil before wiring it in.
func New(
	cfg *config.Config,
	lookup TechniqueLookup,
	logger *zerolog.Logger,
) (*Manager, error) {
	log := logger.With().Str("service", "export").Logger()
	m := &Manager{
		minSeverity: cfg.Export.MinSeverity,
		logger:      log,
	}

	if cfg.Export.Elastic.URL != "" {
		s, err := NewElasticSink(cfg, lookup, log)
		if err != nil {
			return nil, err
		}
		m.sinks = append(m.sinks, s)
	}

	if cfg.Export.Syslog.Addr != "" {
		s, err := NewSyslogSink(cfg, log)
		if err != nil {
			return nil, err
		}
		m.sinks = append(m.sinks, s)
	}

	if len(m.sinks) == 0 {
		log.Warn().Msg(
			"export enabled but no destination configured; disabled",
		)
		return nil, nil
	}
	return m, nil
}

func (m *Manager) Name() string { return "export" }

// Export satisfies event.EventExporter.
func (m *Manager) Export(
	ev *types.Event, dets []*types.MITREDetection,
) {
	if m.minSeverity > 0 && severity(ev, dets) < m.minSeverity {
		return
	}
	for _, s := range m.sinks {
		s.Submit(ev, dets)
	}
}

func (m *Manager) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, s := range m.sinks {
		m.logger.Info().Str("sink", s.Name()).Msg("export sink enabled")
		wg.Add(1)
		go func(s Sink) {
			defer wg.Done()
			s.Run(ctx)
		}(s)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	tick := time.NewTicker(time.Minute)
	defer tick.Stop()

	for {
		select {
		case <-done:
			return nil
		case <-tick.C:
			for _, s := range m.sinks {
				st := s.Stats()
				m.logger.Info().
					Str("sink", s.Name()).
					Uint64("sent", st.Sent).
					Uint64("dropped", st.Dropped).
					Uint64("failed", st.Failed).
					Msg("export stats")
			}
		}
	}
}

var _ types.Service = (*Manager)(nil)