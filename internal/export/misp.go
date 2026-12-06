// misp.go: a MISP event in MISP's JSON format (the shape MISP's
// "Import from MISP JSON" and /events/add accept: {"Event": {...}}; field
// meanings per MISP's core format, https://www.misp-project.org/datamodels/).
//
// Defaults are the cautious ones: distribution 0 ("your organisation
// only"), TLP:AMBER, unpublished: a sandbox export is reviewed before it
// is shared further. Techniques become MISP's ATT&CK galaxy tags,
// misp-galaxy:mitre-attack-pattern="<MITRE name> - <ID>".
package export

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type mispAttribute struct {
	UUID     string `json:"uuid"`
	Type     string `json:"type"`
	Category string `json:"category"`
	Value    string `json:"value"`
	ToIDS    bool   `json:"to_ids"`
	Comment  string `json:"comment,omitempty"`
}

type mispTag struct {
	Name string `json:"name"`
}

// threatLevel maps the verdict to MISP's threat_level_id: 1 high,
// 2 medium, 3 low, 4 undefined.
func threatLevel(verdict string) string {
	switch verdict {
	case "malicious":
		return "1"
	case "suspicious":
		return "2"
	}
	return "4"
}

// MISP returns the event for session id, generated at gen.
func MISP(id string, gen time.Time, iocs IOCs) ([]byte, error) {
	var attrs []mispAttribute
	add := func(typ, cat, value, comment string) {
		attrs = append(attrs, mispAttribute{UUID: uuidOf("misp-attribute", id, typ, value), Type: typ, Category: cat, Value: value, ToIDS: true, Comment: comment})
	}
	for _, f := range iocs.Files {
		cat, comment := "Payload delivery", "Sample submitted to Cherry"
		if f.Dropped {
			cat, comment = "Artifacts dropped", "File the sample dropped"
		} else if f.FromSampleFile {
			comment = "File inside the submitted sample"
		}
		if f.Name != "" && !strings.Contains(f.Name, "|") {
			add("filename|sha256", cat, f.Name+"|"+f.SHA256, comment)
		} else {
			add("sha256", cat, f.SHA256, comment)
		}
		if f.MD5 != "" {
			add("md5", cat, f.MD5, comment)
		}
		if f.SHA1 != "" {
			add("sha1", cat, f.SHA1, comment)
		}
	}
	for _, d := range iocs.Domains {
		add("domain", "Network activity", d, iocs.describe(d, "Domain the sample looked up"))
	}
	for _, ip := range iocs.IPs {
		add("ip-dst", "Network activity", ip, iocs.describe(ip, "Address the sample contacted"))
	}
	for _, u := range iocs.URLs {
		add("url", "Network activity", u, "URL the sample requested")
	}
	if attrs == nil {
		attrs = []mispAttribute{}
	}
	tags := []mispTag{{Name: "tlp:amber"}}
	for _, t := range iocs.Techniques {
		tags = append(tags, mispTag{Name: `misp-galaxy:mitre-attack-pattern="` + t.Name + ` - ` + t.ID + `"`})
	}
	ev := map[string]any{"Event": map[string]any{
		"uuid":            uuidOf("misp-event", id),
		"info":            "Cherry sandbox session " + id + sampleSuffix(iocs.Sample) + " (" + or(iocs.Verdict, "none") + ")",
		"date":            gen.UTC().Format("2006-01-02"),
		"timestamp":       strconv.FormatInt(gen.Unix(), 10),
		"threat_level_id": threatLevel(iocs.Verdict),
		"analysis":        "2", // completed: the run is over
		"distribution":    "0", // your organisation only
		"published":       false,
		"Attribute":       attrs,
		"Tag":             tags,
	}}
	return json.MarshalIndent(ev, "", " ")
}

// uuidOf is the bare UUIDv5 of stixID's scheme ("<kind>--<uuid>").
func uuidOf(kind string, parts ...string) string {
	return strings.TrimPrefix(stixID(kind, parts...), kind+"--")
}
