// ids.go: Suricata alerts over the run's packet capture (#30).
//
// After a run, cmd/cherry replays its PCAP through Suricata (internal/ids)
// and records one host-written "ids" event, {"Alerts": [..]}, in the
// finished session. That event is stamped when the pass ended, after the
// run, so it is placed by each alert's own packet time (Alert.TS): an
// alert appears in replay at the moment its packet was seen, and the event
// does not stretch the session's duration.
//
// Verdict: each distinct rule (SID) adds idsWeight[severity]. Severity 1
// (Emerging Threats uses it for trojan, exploit and C2 activity) alone makes
// a run malicious; 2 counts as much as a suspicious technique; 3+ (policy,
// informational) barely moves it.
package analysis

import (
	"fmt"
	"sort"
	"strconv"
)

// IDSAlert is one Suricata alert (wire contract with internal/ids.Alert).
type IDSAlert struct {
	TS        int64  `json:"TS"`
	SID       int64  `json:"SID"`
	Rev       int64  `json:"Rev"`
	Signature string `json:"Signature"`
	Category  string `json:"Category"`
	Severity  int    `json:"Severity"`
	Proto     string `json:"Proto"`
	AppProto  string `json:"AppProto,omitempty"`
	Src       string `json:"Src"`
	Dst       string `json:"Dst"`
	Host      string `json:"Host,omitempty"`
	URL       string `json:"URL,omitempty"`
}

// IDSEvent is the recorded "ids" event.
type IDSEvent struct {
	Alerts []IDSAlert `json:"Alerts"`
}

func idsWeight(sev int) int {
	switch sev {
	case 1:
		return scoreMalicious
	case 2:
		return scoreSuspicious
	}
	return 1
}

func idsCard(a IDSAlert, first int64) Card {
	sev := "severity " + strconv.Itoa(a.Severity)
	proto := a.Proto
	if a.AppProto != "" && a.AppProto != "failed" {
		proto += "/" + a.AppProto
	}
	where := a.Dst
	if a.Host != "" {
		where = a.Host + " (" + a.Dst + ")"
	}
	return Card{
		Kind: "ids", At: (a.TS - first) / 1000, Title: trunc(a.Signature, cardValueMax),
		Fields: []KV{
			{Key: "Category", Value: trunc(or(a.Category, "N/A"), cardValueMax)},
			{Key: "Severity", Value: sev},
			{Key: "Flow", Value: trunc(a.Src+" → "+where, cardValueMax)},
		},
		Detail: []KV{
			{Key: "Signature", Value: a.Signature},
			{Key: "SID", Value: fmt.Sprintf("%d (rev %d)", a.SID, a.Rev)},
			{Key: "Category", Value: or(a.Category, "N/A")},
			{Key: "Severity", Value: sev},
			{Key: "Protocol", Value: proto},
			{Key: "Source", Value: a.Src},
			{Key: "Destination", Value: a.Dst},
			{Key: "Host", Value: or(a.Host, "N/A")},
			{Key: "URL", Value: or(a.URL, "N/A")},
		},
		Summary: fmt.Sprintf("Suricata alert: %s\nSID: %d\nCategory: %s\nSeverity: %d\nFlow: %s -> %s\n",
			a.Signature, a.SID, a.Category, a.Severity, a.Src, where),
		Tags: []Tag{},
	}
}

// withIDSVerdict adds each distinct alerting rule to the verdict.
func withIDSVerdict(v Verdict, alerts []IDSAlert) Verdict {
	bySID := map[int64]IDSAlert{}
	for _, a := range alerts {
		if _, ok := bySID[a.SID]; !ok { // a rule's severity is fixed: the first alert stands for it
			bySID[a.SID] = a
		}
	}
	sids := make([]int64, 0, len(bySID))
	for s := range bySID {
		sids = append(sids, s)
	}
	sort.Slice(sids, func(i, j int) bool { return sids[i] < sids[j] })
	for _, s := range sids {
		a := bySID[s]
		v.Score += idsWeight(a.Severity)
		v.Reasons = append(v.Reasons, fmt.Sprintf("Suricata %s (sid %d, severity %d)", a.Signature, a.SID, a.Severity))
	}
	v.Level = levelOf(v.Score)
	return v
}
