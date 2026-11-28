/*
©AngelaMos | 2026
classes.go

Mapping of Hive event types to SIEM vocabularies

Each EventType maps to an ECS event.category / event.type pair, a
CEF device event class ID and name, and a base severity (0-10).
Events that carry MITRE detections are bumped by two points.
*/

package export

import "github.com/CarterPerez-dev/hive/pkg/types"

type eventClass struct {
	category []string
	ecsType  []string
	cefID    string
	cefName  string
	base     int
}

var classes = map[types.EventType]eventClass{
	types.EventConnect: {
		[]string{"network"}, []string{"connection", "start"},
		"100", "Connection opened", 1,
	},
	types.EventDisconnect: {
		[]string{"network"}, []string{"connection", "end"},
		"101", "Connection closed", 1,
	},
	types.EventLoginSuccess: {
		[]string{"authentication"}, []string{"start"},
		"200", "Login accepted", 5,
	},
	types.EventLoginFailed: {
		[]string{"authentication"}, []string{"start"},
		"201", "Login rejected", 3,
	},
	types.EventCommand: {
		[]string{"process"}, []string{"info"},
		"300", "Command executed", 4,
	},
	types.EventCommandOutput: {
		[]string{"process"}, []string{"info"},
		"301", "Command output", 2,
	},
	types.EventFileUpload: {
		[]string{"file"}, []string{"creation"},
		"400", "File uploaded", 7,
	},
	types.EventFileDownload: {
		[]string{"file"}, []string{"access"},
		"401", "File downloaded", 6,
	},
	types.EventRequest: {
		[]string{"web"}, []string{"access"},
		"500", "Web request", 2,
	},
	types.EventExploit: {
		[]string{"intrusion_detection"}, []string{"info"},
		"600", "Exploit attempt", 8,
	},
	types.EventScan: {
		[]string{"intrusion_detection", "network"}, []string{"info"},
		"700", "Scan detected", 4,
	},
}

var defaultClass = eventClass{
	[]string{"network"}, []string{"info"},
	"999", "Unclassified activity", 1,
}

func classOf(t types.EventType) eventClass {
	if c, ok := classes[t]; ok {
		return c
	}
	return defaultClass
}

// severity is on the CEF 0-10 scale and is reused for ECS
// event.severity and (mapped down) the syslog severity.
func severity(
	ev *types.Event, dets []*types.MITREDetection,
) int {
	s := classOf(ev.EventType).base
	if len(dets) > 0 {
		s += 2
	}
	return min(s, 10)
}