/*
©AngelaMos | 2026
util.go

Shared helpers for the SIEM exporters

UTF-8 safe truncation, control-character scrubbing, service-data
parsing and credential redaction.
*/

package export

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// truncateUTF8 cuts s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// sanitizeControl replaces control characters (including CR/LF, which
// would break newline-framed syslog) with spaces.
func sanitizeControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// sanitizeToken makes s a valid RFC 5424 HOSTNAME / APP-NAME / MSGID:
// printable ASCII, no spaces, bounded length, "-" when empty.
func sanitizeToken(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 33 && r <= 126 {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func dataMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func str(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

// serviceDataString returns the raw service data JSON, with the
// password field redacted unless includeSecrets is set. Note that
// free-form fields (for example an HTTP request body) are exported
// as captured.
func serviceDataString(
	raw json.RawMessage, m map[string]any, includeSecrets bool,
) string {
	if len(raw) == 0 {
		return ""
	}
	if includeSecrets || m == nil {
		return string(raw)
	}
	if _, ok := m["password"]; !ok {
		return string(raw)
	}

	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = v
	}
	cp["password"] = "[redacted]"

	b, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return string(b)
}