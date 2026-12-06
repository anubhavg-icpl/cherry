// Package analysis turns raw session events into the cards the analyst UI
// shows. It is pure (no network, no globals) so replay at any point in time is
// just Build(events, until).
//
// This file is the contract shared with internal/web; change it with both.
package analysis

import "encoding/json"

// KV is one labelled field on a card, in display order.
type KV struct {
	Key   string `json:"k"`
	Value string `json:"v"`
	Group string `json:"g,omitempty"` // Detail only: rows sharing a group (e.g. "Headers") are shown under one heading
}

// Card is one observation (a process start, registry write, connection or
// HTTP request).
type Card struct {
	Kind    string `json:"kind"`    // "proc" | "reg" | "net" | "http" | "dns" | "file" | "ids" | "config"
	At      int64  `json:"at"`      // seconds since the session's first event
	Title   string `json:"title"`   // short headline
	Fields  []KV   `json:"fields"`  // shown on the card (values truncated for display)
	Detail  []KV   `json:"detail"`  // every guest value, as labelled rows for the "Details" dialog
	Summary string `json:"summary"` // "key: value\n" lines sent to the AI verdict
	Tags    []Tag  `json:"tags"`    // ATT&CK techniques with evidence (attack.go); never null
	// Download is the SHA-256 of host-stored content for this card (file
	// cards whose bytes the guest uploaded, #18, memory dumps, and the
	// submitted sample's files, samplefile.go); "" = nothing to download.
	Download string `json:"download,omitempty"`
	// Yara: the analyst's YARA rules that matched this file's content (#31).
	Yara []YaraMatch `json:"yara,omitempty"`
	// Capa: what this file's content can do, per capa (#33); static.
	Capa []CapaCapability `json:"capa,omitempty"`
	// Config: the structured side of a "config" card (malconfig.go), for
	// the exports; the rows in Fields and Detail are its display form.
	Config *ConfigInfo `json:"config,omitempty"`
	// PID: the guest process this event itself names (proc Id, net
	// OwningProcess, memdump PID), canonical decimal; "" when the event
	// names none (reg, file, dns, http never do). The process tree's
	// marks attribute cards by it (proctags.go).
	PID string `json:"pid,omitempty"`
}

// ProcNode is one row of the flattened process tree (pre-order walk). The
// threat marks are over the cards attributed to this PID (proctags.go);
// all empty = nothing in this view names the process.
type ProcNode struct {
	Name    string `json:"name"`
	PID     string `json:"pid"`
	Cmdline string `json:"cmdline"`
	Depth   int    `json:"depth"`
	// Level is "malicious" | "suspicious" by the session verdict's own
	// weights and thresholds; "" below suspicious.
	Level    string   `json:"level,omitempty"`
	Score    int      `json:"score,omitempty"`
	Tags     []Tag    `json:"tags,omitempty"`     // distinct techniques, heaviest first
	Families []string `json:"families,omitempty"` // YARA family names from its memory dumps
}

// View is everything the UI renders for one point in time. Card slices are
// newest first (the UI shows the latest on the left).
type View struct {
	Duration int64           `json:"duration"` // seconds from first to last event of the whole session
	Net      []Card          `json:"net"`
	Proc     []Card          `json:"proc"`
	Reg      []Card          `json:"reg"`
	HTTP     []Card          `json:"http"`
	DNS      []Card          `json:"dns"`
	File     []Card          `json:"file"`
	IDS      []Card          `json:"ids"`    // Suricata alerts over the run's capture (#30), placed at their packet time
	Config   []Card          `json:"config"` // malware configurations the host extracted (#39, malconfig.go); never null
	Tree     []ProcNode      `json:"tree"`
	Matrix   []MatrixColumn  `json:"matrix"`           // ATT&CK by tactic over this view's cards (#32, matrix.go)
	Sample   json.RawMessage `json:"sample,omitempty"` // sample.Info recorded by the host at run start
	Guest    string          `json:"guest,omitempty"`  // the guest address the session was bound to (session/guest.go)
	Verdict  Verdict         `json:"verdict"`          // over the cards in this view (so it follows the replay slider)
}
