/*
©AngelaMos | 2026
export.go

SIEM export settings

Controls the optional export pipeline that ships enriched honeypot
events to a SIEM: Elasticsearch (ECS over the bulk API) and/or a
syslog collector (CEF or RFC 5424 over UDP/TCP). Everything is off
until HIVE_EXPORT_ENABLED is set and at least one destination has
an address.
*/

package config

import (
	"os"
	"strings"
	"time"
)

const (
	DefaultExportQueueSize     = 10000
	DefaultExportBatchSize     = 200
	DefaultExportFlushInterval = 2 * time.Second
	DefaultExportTimeout       = 10 * time.Second
	DefaultExportIndex         = "hive-events"

	DefaultSyslogNetwork  = "udp"
	DefaultSyslogFormat   = "cef"
	DefaultSyslogFacility = 16 // local0
	DefaultSyslogMaxBytes = 1023
	DefaultSyslogAppName  = "hive"

	ExportFormatCEF     = "cef"
	ExportFormatRFC5424 = "rfc5424"
)

type ExportConfig struct {
	Enabled bool `yaml:"enabled"`
	// QueueSize is per destination. A full queue drops events; it
	// never blocks the event processor.
	QueueSize int `yaml:"queue_size"`
	// MinSeverity drops events scoring below it (0-10) before they
	// reach any destination. 0 exports everything.
	MinSeverity int `yaml:"min_severity"`
	// IncludePasswords keeps captured passwords in exported
	// service data. Off by default so credentials stay out of the
	// SIEM.
	IncludePasswords bool                `yaml:"include_passwords"`
	Elastic          ElasticExportConfig `yaml:"elastic"`
	Syslog           SyslogExportConfig  `yaml:"syslog"`
}

type ElasticExportConfig struct {
	URL           string        `yaml:"url"`
	Index         string        `yaml:"index"`
	DataStream    bool          `yaml:"data_stream"`
	APIKey        string        `yaml:"api_key"`
	Username      string        `yaml:"username"`
	Password      string        `yaml:"password"`
	BatchSize     int           `yaml:"batch_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	Timeout       time.Duration `yaml:"timeout"`
}

type SyslogExportConfig struct {
	Addr     string `yaml:"addr"`
	Network  string `yaml:"network"` // udp | tcp
	Format   string `yaml:"format"`  // cef | rfc5424
	Facility int    `yaml:"facility"`
	AppName  string `yaml:"app_name"`
	// MaxBytes caps the whole syslog line, header included.
	MaxBytes int `yaml:"max_bytes"`
}

func DefaultExport() ExportConfig {
	return ExportConfig{
		QueueSize: DefaultExportQueueSize,
		Elastic: ElasticExportConfig{
			Index:         DefaultExportIndex,
			BatchSize:     DefaultExportBatchSize,
			FlushInterval: DefaultExportFlushInterval,
			Timeout:       DefaultExportTimeout,
		},
		Syslog: SyslogExportConfig{
			Network:  DefaultSyslogNetwork,
			Format:   DefaultSyslogFormat,
			Facility: DefaultSyslogFacility,
			AppName:  DefaultSyslogAppName,
			MaxBytes: DefaultSyslogMaxBytes,
		},
	}
}

func applyExportEnv(cfg *Config) {
	e := &cfg.Export

	applyBoolOverride("HIVE_EXPORT_ENABLED", &e.Enabled)
	applyBoolOverride(
		"HIVE_EXPORT_INCLUDE_PASSWORDS", &e.IncludePasswords,
	)
	applyPortOverride("HIVE_EXPORT_QUEUE_SIZE", &e.QueueSize)
	applyPortOverride("HIVE_EXPORT_MIN_SEVERITY", &e.MinSeverity)

	if v := os.Getenv("HIVE_EXPORT_ES_URL"); v != "" {
		e.Elastic.URL = v
	}
	if v := os.Getenv("HIVE_EXPORT_ES_INDEX"); v != "" {
		e.Elastic.Index = v
	}
	applyBoolOverride("HIVE_EXPORT_ES_DATASTREAM", &e.Elastic.DataStream)
	if v := os.Getenv("HIVE_EXPORT_ES_API_KEY"); v != "" {
		e.Elastic.APIKey = v
	}
	if v := os.Getenv("HIVE_EXPORT_ES_USER"); v != "" {
		e.Elastic.Username = v
	}
	if v := os.Getenv("HIVE_EXPORT_ES_PASSWORD"); v != "" {
		e.Elastic.Password = v
	}
	applyPortOverride("HIVE_EXPORT_BATCH_SIZE", &e.Elastic.BatchSize)
	if v := os.Getenv("HIVE_EXPORT_FLUSH_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			e.Elastic.FlushInterval = d
		}
	}

	if v := os.Getenv("HIVE_EXPORT_SYSLOG_ADDR"); v != "" {
		e.Syslog.Addr = v
	}
	if v := os.Getenv("HIVE_EXPORT_SYSLOG_NETWORK"); v != "" {
		e.Syslog.Network = strings.ToLower(v)
	}
	if v := os.Getenv("HIVE_EXPORT_SYSLOG_FORMAT"); v != "" {
		e.Syslog.Format = strings.ToLower(v)
	}
	applyPortOverride("HIVE_EXPORT_SYSLOG_FACILITY", &e.Syslog.Facility)
	applyPortOverride("HIVE_EXPORT_SYSLOG_MAX_BYTES", &e.Syslog.MaxBytes)
}