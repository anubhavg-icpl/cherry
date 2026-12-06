// stix.go: a STIX 2.1 bundle (OASIS STIX Version 2.1, 10 June 2021,
// https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html).
//
// Shape: the Cherry identity (section 4.5), one report (4.14) whose
// object_refs name everything else, one indicator (4.7) per IOC with a STIX
// pattern (section 9), and one attack-pattern (4.1) per ATT&CK technique,
// tied to MITRE by its external reference (as MITRE's own STIX data does).
//
// Checked with OASIS's stix2-validator 3.3.2 (--strict-types): valid, with
// two known warnings. {103}: ids are UUIDv5, where the spec says SDO ids
// SHOULD be UUIDv4; deliberate, for stable re-exports (cherryNS). {302}:
// ATT&CK references carry a URL without a hash, like MITRE's own data.
package export

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// cherryNS roots every id Cherry mints (UUIDv5, RFC 9562 section 5.5):
// the same session and value always give the same id. Arbitrary, but
// NEVER change it: every id ever exported would change with it, and SOC
// tools would see the same indicators as new ones.
var cherryNS = uuid.MustParse("6f1c4c5e-8a1e-5d9b-9c3e-2a0f7b1d4e63")

func stixID(typ string, parts ...string) string {
	return typ + "--" + uuid.NewSHA1(cherryNS, []byte(typ+"\x00"+strings.Join(parts, "\x00"))).String()
}

// stixTime: STIX timestamps are RFC 3339 in UTC with a "Z" (section 3.2);
// millisecond precision is what most consumers expect.
func stixTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// patternString quotes a value for a STIX pattern string literal: only
// backslash and the single quote are escaped (section 9.2).
func patternString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// STIX returns the bundle for session id, generated at gen.
func STIX(id string, gen time.Time, iocs IOCs) ([]byte, error) {
	ts := stixTime(gen)
	identity := map[string]any{
		"type": "identity", "spec_version": "2.1", "id": stixID("identity", "cherry"),
		"created": stixTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), "modified": stixTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		"name": "Cherry malware sandbox", "identity_class": "system",
	}
	var objects []any
	var refs []string
	sdo := func(typ string, extra map[string]any, key ...string) {
		o := map[string]any{"type": typ, "spec_version": "2.1", "id": stixID(typ, append([]string{id}, key...)...),
			"created": ts, "modified": ts, "created_by_ref": identity["id"]}
		for k, v := range extra {
			o[k] = v
		}
		objects = append(objects, o)
		refs = append(refs, o["id"].(string))
	}
	indicator := func(name, pattern, desc string) {
		sdo("indicator", map[string]any{"name": name, "description": desc, "pattern": pattern, "pattern_type": "stix",
			"valid_from": ts, "indicator_types": []string{"malicious-activity"}}, pattern)
	}
	for _, f := range iocs.Files {
		desc := "Sample submitted to Cherry"
		if f.Dropped {
			desc = "File the sample dropped"
		} else if f.FromSampleFile {
			desc = "File inside the submitted sample"
		}
		indicator(or(f.Name, f.SHA256), "[file:hashes.'SHA-256' = "+patternString(f.SHA256)+"]", desc)
	}
	for _, d := range iocs.Domains {
		indicator(d, "[domain-name:value = "+patternString(d)+"]", iocs.describe(d, "Domain the sample looked up"))
	}
	for _, ip := range iocs.IPs {
		typ := "ipv4-addr"
		if strings.Contains(ip, ":") {
			typ = "ipv6-addr"
		}
		indicator(ip, "["+typ+":value = "+patternString(ip)+"]", iocs.describe(ip, "Address the sample contacted"))
	}
	for _, u := range iocs.URLs {
		indicator(u, "[url:value = "+patternString(u)+"]", "URL the sample requested")
	}
	for _, t := range iocs.Techniques {
		sdo("attack-pattern", map[string]any{"name": t.Name, "external_references": []map[string]string{{
			"source_name": "mitre-attack", "external_id": t.ID,
			"url": "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/",
		}}}, t.ID)
	}
	refs = append(refs, identity["id"].(string)) // object_refs must not be empty (section 4.14)
	report := map[string]any{
		"type": "report", "spec_version": "2.1", "id": stixID("report", id),
		"created": ts, "modified": ts, "published": ts, "created_by_ref": identity["id"],
		"name":         "Cherry sandbox session " + id + sampleSuffix(iocs.Sample),
		"description":  "Verdict: " + or(iocs.Verdict, "none") + ". Exported by Cherry from what the sample did in an isolated VM.",
		"report_types": []string{"malware"},
		"object_refs":  refs,
	}
	bundle := map[string]any{
		"type": "bundle", "id": stixID("bundle", id, ts),
		"objects": append([]any{identity, report}, objects...),
	}
	return json.MarshalIndent(bundle, "", " ")
}

func sampleSuffix(s string) string {
	if s == "" {
		return ""
	}
	return ": " + s
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
