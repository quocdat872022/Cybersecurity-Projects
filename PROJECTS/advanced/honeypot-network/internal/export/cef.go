/*
©AngelaMos | 2026
cef.go

ArcSight Common Event Format formatter

Builds CEF:0 lines. Header fields escape backslash and pipe;
extension values escape backslash, equals and line breaks. Syslog
transports commonly cap a message at 1023 bytes, so BuildCEF takes a
byte budget: fixed fields are added in priority order while they fit,
and the raw service data (msg=) gets whatever room is left, cut on a
UTF-8 boundary and never inside an escape sequence.
*/

package export

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	// Attacker-controlled strings (usernames, paths, user agents)
	// are capped before escaping so one field cannot eat the budget.
	cefFieldCap = 128
	ellipsis    = "..."
)

var (
	cefHeaderReplacer = strings.NewReplacer(
		`\`, `\\`, `|`, `\|`, "\n", " ", "\r", " ",
	)
	cefExtReplacer = strings.NewReplacer(
		`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`,
	)
)

func cefHeaderEsc(s string) string { return cefHeaderReplacer.Replace(s) }
func cefExtEsc(s string) string    { return cefExtReplacer.Replace(s) }

// BuildCEF renders one CEF line. maxLen <= 0 disables the budget.
func BuildCEF(
	ev *types.Event,
	dets []*types.MITREDetection,
	includeSecrets bool,
	maxLen int,
) string {
	cls := classOf(ev.EventType)
	data := dataMap(ev.ServiceData)

	ts := ev.Timestamp.UTC()
	if ev.Timestamp.IsZero() {
		ts = time.Now().UTC()
	}

	header := fmt.Sprintf(
		"CEF:0|%s|%s|%s|%s|%s|%d|",
		cefHeaderEsc(config.ToolVendor),
		cefHeaderEsc(config.ToolName),
		cefHeaderEsc(config.ToolVersion),
		cls.cefID,
		cefHeaderEsc(ev.ServiceType.Label()+" "+cls.cefName),
		severity(ev, dets),
	)

	var pieces []string
	add := func(k, v string) {
		if v == "" {
			return
		}
		pieces = append(pieces,
			k+"="+cefExtEsc(truncateUTF8(v, cefFieldCap)))
	}
	addCS := func(n int, label, v string) {
		if v == "" {
			return
		}
		pieces = append(pieces, fmt.Sprintf(
			"cs%dLabel=%s cs%d=%s",
			n, label, n, cefExtEsc(truncateUTF8(v, cefFieldCap)),
		))
	}

	add("rt", strconv.FormatInt(ts.UnixMilli(), 10))
	if ip := net.ParseIP(ev.SourceIP); ip != nil {
		add("src", ip.String())
	}
	if ev.SourcePort > 0 {
		add("spt", strconv.Itoa(ev.SourcePort))
	}
	if ev.DestPort > 0 {
		add("dpt", strconv.Itoa(ev.DestPort))
	}
	add("proto", strings.ToUpper(ev.Protocol.String()))
	add("act", ev.EventType.String())
	add("deviceExternalId", ev.SensorID)
	add("externalId", ev.ID)
	add("suser", str(data, "username"))
	addCS(1, "sessionId", ev.SessionID)
	addCS(2, "service", ev.ServiceType.String())

	if len(dets) > 0 {
		ids := make([]string, len(dets))
		for i, d := range dets {
			ids[i] = d.TechniqueID
		}
		addCS(3, "mitreTechniques", strings.Join(ids, ","))
	}
	if ev.Geo != nil {
		addCS(4, "srcCountry", ev.Geo.CountryCode)
	}

	add("requestClientApplication", str(data, "user_agent"))
	add("request", str(data, "path"))
	add("requestMethod", str(data, "method"))

	var b strings.Builder
	b.WriteString(header)

	first := true
	for _, p := range pieces {
		extra := len(p)
		if !first {
			extra++
		}
		if maxLen > 0 && b.Len()+extra > maxLen {
			continue
		}
		if !first {
			b.WriteByte(' ')
		}
		b.WriteString(p)
		first = false
	}

	raw := serviceDataString(ev.ServiceData, data, includeSecrets)
	if raw != "" {
		esc := cefExtEsc(raw)
		sep := ""
		if !first {
			sep = " "
		}
		if maxLen > 0 {
			room := maxLen - b.Len() - len(sep) - len("msg=")
			esc = truncateEscaped(esc, room)
		}
		if esc != "" {
			b.WriteString(sep)
			b.WriteString("msg=")
			b.WriteString(esc)
		}
	}

	return b.String()
}

// truncateEscaped cuts an already-escaped extension value to room
// bytes (ellipsis included). It never splits a UTF-8 rune and never
// leaves a dangling backslash that would escape the next character.
func truncateEscaped(esc string, room int) string {
	if len(esc) <= room {
		return esc
	}
	if room <= len(ellipsis) {
		return ""
	}

	cut := truncateUTF8(esc, room-len(ellipsis))

	slashes := 0
	for i := len(cut) - 1; i >= 0 && cut[i] == '\\'; i-- {
		slashes++
	}
	if slashes%2 == 1 {
		cut = cut[:len(cut)-1]
	}

	return cut + ellipsis
}