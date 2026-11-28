/*
©AngelaMos | 2026
ecs.go

Elastic Common Schema formatter

Each honeypot event becomes one ECS document with event.kind
"event". Every MITRE detection on that event becomes an additional
document with event.kind "alert" carrying threat.* and rule.*
fields, so detection rules and dashboards can key off kind alone.
Raw service data is stored as a single string field rather than a
nested object: attacker-controlled keys (HTTP headers, JSON bodies)
would otherwise explode the index mapping.
*/

package export

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	ECSVersion          = "8.11.0"
	maxServiceDataBytes = 32 << 10
)

// TechniqueLookup is satisfied by *mitre.Index.
type TechniqueLookup interface {
	Get(id string) *mitre.Technique
}

// Doc is one ready-to-ship ECS document.
type Doc struct {
	ID   string
	Time time.Time
	Body []byte
}

var tactics = map[string]struct{ id, name string }{
	"reconnaissance":      {"TA0043", "Reconnaissance"},
	"initial-access":      {"TA0001", "Initial Access"},
	"execution":           {"TA0002", "Execution"},
	"persistence":         {"TA0003", "Persistence"},
	"credential-access":   {"TA0006", "Credential Access"},
	"discovery":           {"TA0007", "Discovery"},
	"lateral-movement":    {"TA0008", "Lateral Movement"},
	"command-and-control": {"TA0011", "Command and Control"},
	"impact":              {"TA0040", "Impact"},
}

type ecsDoc struct {
	Timestamp   time.Time     `json:"@timestamp"`
	ECS         ecsVersion    `json:"ecs"`
	Message     string        `json:"message,omitempty"`
	Event       ecsEvent      `json:"event"`
	Tags        []string      `json:"tags,omitempty"`
	Observer    ecsObserver   `json:"observer"`
	Source      ecsEndpoint   `json:"source"`
	Destination *ecsEndpoint  `json:"destination,omitempty"`
	Network     ecsNetwork    `json:"network"`
	Service     ecsService    `json:"service"`
	User        *ecsUser      `json:"user,omitempty"`
	URL         *ecsURL       `json:"url,omitempty"`
	HTTP        *ecsHTTP      `json:"http,omitempty"`
	UserAgent   *ecsUserAgent `json:"user_agent,omitempty"`
	Process     *ecsProcess   `json:"process,omitempty"`
	Rule        *ecsRule      `json:"rule,omitempty"`
	Threat      *ecsThreat    `json:"threat,omitempty"`
	Hive        ecsHive       `json:"hive"`
}

type ecsVersion struct {
	Version string `json:"version"`
}

type ecsEvent struct {
	Kind     string     `json:"kind"`
	Category []string   `json:"category"`
	Type     []string   `json:"type"`
	Action   string     `json:"action,omitempty"`
	Outcome  string     `json:"outcome,omitempty"`
	Dataset  string     `json:"dataset"`
	Module   string     `json:"module"`
	ID       string     `json:"id,omitempty"`
	Severity int        `json:"severity"`
	Created  *time.Time `json:"created,omitempty"`
}

type ecsObserver struct {
	Name    string `json:"name,omitempty"`
	Type    string `json:"type"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version"`
}

type ecsEndpoint struct {
	IP   string  `json:"ip,omitempty"`
	Port int     `json:"port,omitempty"`
	Geo  *ecsGeo `json:"geo,omitempty"`
	AS   *ecsAS  `json:"as,omitempty"`
}

type ecsGeo struct {
	CountryISO  string    `json:"country_iso_code,omitempty"`
	CountryName string    `json:"country_name,omitempty"`
	CityName    string    `json:"city_name,omitempty"`
	Location    *ecsPoint `json:"location,omitempty"`
}

type ecsPoint struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

type ecsAS struct {
	Number       int    `json:"number"`
	Organization ecsOrg `json:"organization"`
}

type ecsOrg struct {
	Name string `json:"name,omitempty"`
}

type ecsNetwork struct {
	Transport string `json:"transport,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
}

type ecsService struct {
	Type string `json:"type"`
}

type ecsUser struct {
	Name string `json:"name"`
}

type ecsURL struct {
	Path  string `json:"path,omitempty"`
	Query string `json:"query,omitempty"`
}

type ecsHTTP struct {
	Request  *ecsHTTPReq  `json:"request,omitempty"`
	Response *ecsHTTPResp `json:"response,omitempty"`
}

type ecsHTTPReq struct {
	Method string `json:"method,omitempty"`
}

type ecsHTTPResp struct {
	StatusCode int `json:"status_code"`
}

type ecsUserAgent struct {
	Original string `json:"original"`
}

type ecsProcess struct {
	CommandLine string `json:"command_line"`
}

type ecsRule struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Ruleset string `json:"ruleset"`
}

type ecsThreat struct {
	Framework string        `json:"framework"`
	Technique *ecsTechnique `json:"technique,omitempty"`
	Tactic    *ecsTactic    `json:"tactic,omitempty"`
}

type ecsTechnique struct {
	ID           []string      `json:"id"`
	Name         []string      `json:"name,omitempty"`
	Reference    []string      `json:"reference,omitempty"`
	Subtechnique *ecsTechnique `json:"subtechnique,omitempty"`
}

type ecsTactic struct {
	ID   []string `json:"id,omitempty"`
	Name []string `json:"name"`
}

type ecsHive struct {
	SessionID   string `json:"session_id,omitempty"`
	ServiceData string `json:"service_data,omitempty"`
}

// BuildECS returns the event document followed by one alert document
// per MITRE detection. Document IDs are deterministic so redelivery
// is idempotent (the bulk "create" action reports a 409 for repeats).
func BuildECS(
	ev *types.Event,
	dets []*types.MITREDetection,
	lookup TechniqueLookup,
	includeSecrets bool,
) []Doc {
	ts := ev.Timestamp.UTC()
	if ev.Timestamp.IsZero() {
		ts = time.Now().UTC()
	}

	data := dataMap(ev.ServiceData)
	cls := classOf(ev.EventType)
	sev := severity(ev, dets)

	base := ecsDoc{
		Timestamp: ts,
		ECS:       ecsVersion{Version: ECSVersion},
		Message: fmt.Sprintf(
			"%s %s from %s",
			ev.ServiceType.Label(), ev.EventType.String(),
			ev.SourceIP,
		),
		Event: ecsEvent{
			Kind:     "event",
			Category: cls.category,
			Type:     cls.ecsType,
			Action:   ev.EventType.String(),
			Dataset:  "hive." + ev.ServiceType.String(),
			Module:   "hive",
			ID:       ev.ID,
			Severity: sev,
		},
		Tags: ev.Tags,
		Observer: ecsObserver{
			Name:    ev.SensorID,
			Type:    "honeypot",
			Vendor:  config.ToolVendor,
			Product: config.ToolName,
			Version: config.ToolVersion,
		},
		Source: sourceEndpoint(ev),
		Network: ecsNetwork{
			Transport: ev.Protocol.String(),
			Protocol:  ev.ServiceType.String(),
		},
		Service: ecsService{Type: ev.ServiceType.String()},
		Hive: ecsHive{
			SessionID: ev.SessionID,
			ServiceData: truncateUTF8(
				serviceDataString(
					ev.ServiceData, data, includeSecrets,
				),
				maxServiceDataBytes,
			),
		},
	}

	if !ev.ReceivedAt.IsZero() {
		created := ev.ReceivedAt.UTC()
		base.Event.Created = &created
	}

	switch ev.EventType {
	case types.EventLoginSuccess:
		base.Event.Outcome = "success"
	case types.EventLoginFailed:
		base.Event.Outcome = "failure"
	default:
	}

	if ev.DestPort > 0 {
		base.Destination = &ecsEndpoint{Port: ev.DestPort}
	}

	applyServiceFields(&base, ev, data)

	docs := make([]Doc, 0, 1+len(dets))
	docs = append(docs, marshalDoc(base, ev.ID, ts)...)

	for _, d := range dets {
		a := base
		a.Event.Kind = "alert"
		a.Event.Category = []string{"intrusion_detection"}
		a.Event.Type = []string{"info"}
		a.Event.Action = "technique-detected"
		a.Event.Outcome = ""
		a.Event.Severity = max(sev, 7)
		a.Message = fmt.Sprintf(
			"MITRE ATT&CK %s detected from %s",
			d.TechniqueID, ev.SourceIP,
		)
		a.Threat = buildThreat(d, lookup)

		name := d.TechniqueID
		if lookup != nil {
			if t := lookup.Get(d.TechniqueID); t != nil {
				name = t.Name
			}
		}
		a.Rule = &ecsRule{
			ID: d.TechniqueID, Name: name, Ruleset: "hive-mitre",
		}

		docs = append(docs, marshalDoc(
			a, ev.ID+":"+d.TechniqueID, ts,
		)...)
	}

	return docs
}

func marshalDoc(d ecsDoc, id string, ts time.Time) []Doc {
	b, err := json.Marshal(d)
	if err != nil {
		return nil
	}
	return []Doc{{ID: id, Time: ts, Body: b}}
}

// sourceEndpoint only sets source.ip when it parses: an ip-mapped
// field rejects the whole document on a bad value, and the HTTP
// honeypot falls back to the raw RemoteAddr when it cannot split it.
func sourceEndpoint(ev *types.Event) ecsEndpoint {
	ep := ecsEndpoint{Port: ev.SourcePort}
	if ip := net.ParseIP(ev.SourceIP); ip != nil {
		ep.IP = ip.String()
	}

	g := ev.Geo
	if g == nil {
		return ep
	}

	geo := &ecsGeo{
		CountryISO:  g.CountryCode,
		CountryName: g.Country,
		CityName:    g.City,
	}
	if g.Latitude != 0 || g.Longitude != 0 {
		geo.Location = &ecsPoint{Lat: g.Latitude, Lon: g.Longitude}
	}
	if geo.CountryISO != "" || geo.CountryName != "" ||
		geo.CityName != "" || geo.Location != nil {
		ep.Geo = geo
	}

	if g.ASN != 0 {
		ep.AS = &ecsAS{
			Number:       g.ASN,
			Organization: ecsOrg{Name: g.Org},
		}
	}
	return ep
}

func applyServiceFields(
	d *ecsDoc, ev *types.Event, data map[string]any,
) {
	if data == nil {
		return
	}

	if u := str(data, "username"); u != "" {
		d.User = &ecsUser{Name: u}
	}

	if p := str(data, "path"); p != "" {
		d.URL = &ecsURL{Path: p, Query: str(data, "query")}
	}

	if m := str(data, "method"); m != "" {
		d.HTTP = &ecsHTTP{Request: &ecsHTTPReq{Method: m}}
	}
	if code, ok := data["status"].(float64); ok {
		if d.HTTP == nil {
			d.HTTP = &ecsHTTP{}
		}
		d.HTTP.Response = &ecsHTTPResp{StatusCode: int(code)}
	}

	if ua := str(data, "user_agent"); ua != "" {
		d.UserAgent = &ecsUserAgent{Original: ua}
	}

	isShell := ev.ServiceType == types.ServiceSSH ||
		ev.ServiceType == types.ServiceTelnet
	if cmd := str(data, "command"); cmd != "" &&
		ev.EventType == types.EventCommand && isShell {
		d.Process = &ecsProcess{CommandLine: cmd}
	}
}

// buildThreat emits ECS-correct MITRE fields: a sub-technique such as
// T1059.004 is reported as technique T1059 plus subtechnique T1059.004.
func buildThreat(
	d *types.MITREDetection, lookup TechniqueLookup,
) *ecsThreat {
	parentID, _, isSub := strings.Cut(d.TechniqueID, ".")

	tech := &ecsTechnique{
		ID:        []string{parentID},
		Reference: []string{techniqueURL(parentID)},
	}

	tactic := d.Tactic
	if lookup != nil {
		if p := lookup.Get(parentID); p != nil {
			tech.Name = []string{p.Name}
		}
		if f := lookup.Get(d.TechniqueID); f != nil {
			if tactic == "" {
				tactic = f.Tactic
			}
			if isSub {
				tech.Subtechnique = &ecsTechnique{
					ID:        []string{d.TechniqueID},
					Name:      []string{f.Name},
					Reference: []string{techniqueURL(d.TechniqueID)},
				}
			}
		}
	}
	if isSub && tech.Subtechnique == nil {
		tech.Subtechnique = &ecsTechnique{
			ID:        []string{d.TechniqueID},
			Reference: []string{techniqueURL(d.TechniqueID)},
		}
	}

	t := &ecsThreat{Framework: "MITRE ATT&CK", Technique: tech}
	if tactic != "" {
		if info, ok := tactics[tactic]; ok {
			t.Tactic = &ecsTactic{
				ID:   []string{info.id},
				Name: []string{info.name},
			}
		} else {
			t.Tactic = &ecsTactic{Name: []string{tactic}}
		}
	}
	return t
}

func techniqueURL(id string) string {
	return "https://attack.mitre.org/techniques/" +
		strings.ReplaceAll(id, ".", "/") + "/"
}