// malconfig.go: the "Malware configuration" lane (#39): what internal/malcfg
// read out of the sample's files and memory dumps.
//
//   - "malconfig" is HOST-written (malcfg.Scanner), one event per extracted
//     configuration: {"SHA256","Family","Source","C2":[{"Host","Port","TLS",
//     "Raw"}],"Fields":[{"Key","Value"}]}. A guest cannot post one
//     (guestapi.hostOnly): a forged configuration would put addresses of the
//     sample's choosing into the IOC exports.
//   - Its values are still the sample's own bytes. The UI shows them as text
//     only, every list and string is capped here, and export re-validates
//     each host before it becomes an indicator (export/iocs.go).
//   - Scores nothing and has no ATT&CK tags: finding a configuration says
//     which family it is and where it calls home, which the verdict already
//     weighs through the YARA family rules; making it a second, parser-driven
//     route into the verdict would be a policy decision of its own.
//   - A card is built per event, so replay (Build(events, until)) shows it
//     from the moment the host recorded it.
package analysis

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/malcfg"
)

// TitleConfig is the title of a configuration card.
const TitleConfig = "Malware configuration"

const (
	maxConfigC2     = 32 // C2 entries kept per card (malcfg caps its own at the same number)
	maxConfigFields = 64
	maxConfigKey    = 64 // runes of a field's label
)

// ConfigInfo is the structured side of a configuration card, for
// export.Collect: parsing the display rows back would couple the exports to
// their wording.
type ConfigInfo struct {
	Family string `json:"family"`
	// C2 holds only the entries that parsed as host:port (Host non-empty,
	// Port 1-65535); the others are on the card as text and never become
	// indicators. Never null.
	C2 []C2Server `json:"c2"`
}

// C2Server is one parsed C2 entry of a configuration.
type C2Server struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  *bool  `json:"tls,omitempty"` // nil: the configuration does not say
}

// configCard renders one "malconfig" event; ok is false when it is not a
// configuration (no family, not JSON).
func configCard(data json.RawMessage, at int64) (Card, bool) {
	var c malcfg.Config
	if json.Unmarshal(data, &c) != nil || strings.TrimSpace(c.Family) == "" {
		return Card{}, false
	}
	family := trunc(c.Family, cardValueMax)
	info := &ConfigInfo{Family: family, C2: []C2Server{}}

	var labels []string
	var serverRows []KV
	for i, e := range c.C2 {
		if i == maxConfigC2 {
			break
		}
		label := trunc(e.Raw, guestStrMax)
		if e.Host != "" && e.Port >= 1 && e.Port <= 65535 {
			info.C2 = append(info.C2, C2Server{Host: e.Host, Port: e.Port, TLS: e.TLS})
			label = trunc(e.Host, guestStrMax) + ":" + strconv.Itoa(e.Port)
			if e.TLS != nil {
				label += map[bool]string{true: " (TLS)", false: " (no TLS)"}[*e.TLS]
			}
		}
		labels = append(labels, label)
		serverRows = append(serverRows, KV{Key: "Server " + strconv.Itoa(i+1), Value: label, Group: "C2 servers"})
	}
	servers := "none"
	if len(labels) > 0 {
		servers = strings.Join(labels, ", ")
	}

	var fieldRows []KV
	for i, f := range c.Fields {
		if i == maxConfigFields {
			break
		}
		fieldRows = append(fieldRows, KV{Key: trunc(f.Key, maxConfigKey), Value: trunc(f.Value, guestStrMax), Group: "Configuration"})
	}

	fields := []KV{{Key: "Family", Value: family}, {Key: "C2 servers", Value: trunc(servers, cardValueMax)}}
	for _, r := range fieldRows[:min(2, len(fieldRows))] { // the first two are the botnet name and mutex when the build has them
		fields = append(fields, KV{Key: r.Key, Value: trunc(r.Value, cardValueMax)})
	}
	detail := []KV{
		{Key: "Family", Value: family},
		{Key: "Found in", Value: trunc(or(c.Source, "unknown"), guestStrMax)},
		{Key: "SHA-256", Value: or(validSHA256(c.SHA256), "unknown")},
	}
	detail = append(append(detail, serverRows...), fieldRows...)

	var sum strings.Builder
	sum.WriteString("Malware configuration extracted from the sample's own bytes (" + family + ")\n")
	sum.WriteString("C2 servers: " + trunc(servers, guestStrMax) + "\n")
	for _, r := range fieldRows {
		sum.WriteString(r.Key + ": " + trunc(r.Value, cardValueMax) + "\n")
	}
	return Card{
		Kind: "config", At: at, Title: TitleConfig, Tags: []Tag{},
		Fields: fields, Detail: detail, Summary: sum.String(), Config: info,
	}, true
}
