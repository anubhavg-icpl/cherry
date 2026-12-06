// report.go: download a session as JSON or as a self-contained HTML report (#21).
//
// Invariants:
//   - Everything in a report except the verdict wording is guest- or
//     sample-controlled. The HTML is rendered by html/template (contextual
//     escaping) and carries a CSP that allows no script, no network fetch and
//     no external resource, so an opened report can neither run code nor call
//     home, even if escaping were bypassed.
//   - A report is the whole session (no ?at=): it is what the analyst files.
//   - Cards keep their full Detail rows (Fields are display-truncated).
//   - reportFormat versions the JSON shape; bump it when a field changes meaning.
//   - The HTML's IOC section is export.Collect's (as the exports and the
//     UI's IOCs tab) and defanged: reports get mailed and pasted, where a
//     live URL or domain turns into a link someone clicks.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/export"
	"github.com/anubhavg-icpl/cherry/internal/sample"
)

const reportFormat = 1

// Report is the JSON download: the full analysis view plus provenance.
type Report struct {
	Format    int    `json:"cherry_report"`
	Session   string `json:"session"`
	Generated string `json:"generated"` // RFC 3339, UTC
	analysis.View
}

//go:embed report.html.tmpl
var reportFS embed.FS

var reportTmpl = template.Must(template.New("report.html.tmpl").Funcs(template.FuncMap{
	"indent": func(n int) string { return strings.Repeat("  ", min(max(n, 0), 64)) },
}).ParseFS(reportFS, "report.html.tmpl"))

// reportCSP: no script at all; inline styles only; images only as data: (none today).
const reportCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

type lane struct {
	Name  string
	Cards []analysis.Card
}

type htmlReport struct {
	Report
	Sample *sample.Info
	Lanes  []lane
	IOCs   IOCList
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	format := r.URL.Query().Get("format")
	if format != "json" && format != "html" && format != "stix" && format != "misp" {
		writeErr(w, 400, "format must be json, html, stix or misp")
		return
	}
	events, err := s.d.Store.Load(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(events) == 0 {
		writeErr(w, 404, "session has no events")
		return
	}
	rep := Report{Format: reportFormat, Session: id, Generated: s.now().UTC().Format(time.RFC3339), View: s.d.Builder.Build(events, 0)}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if format == "stix" || format == "misp" { // threat-intel exports (#35)
		gen := s.now().UTC()
		conv, suffix := export.STIX, ".stix.json"
		if format == "misp" {
			conv, suffix = export.MISP, ".misp.json"
		}
		b, err := conv(id, gen, export.Collect(rep.View))
		if err != nil {
			writeErr(w, 500, "export: "+err.Error())
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="cherry-`+id+suffix+`"`)
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
		return
	}
	if format == "json" {
		w.Header().Set("Content-Disposition", `attachment; filename="cherry-`+id+`.json"`)
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
		return
	}
	h := htmlReport{Report: rep, Lanes: []lane{
		{"Processes", rep.Proc}, {"Persistence", rep.Reg}, {"Files", rep.File}, {"Network", rep.Net}, {"HTTP", rep.HTTP}, {"DNS", rep.DNS}, {"IDS alerts", rep.IDS},
		{"Malware configuration", rep.Config},
	}, IOCs: iocList(id, export.Collect(rep.View))}
	if len(rep.Sample) > 0 {
		var info sample.Info
		if json.Unmarshal(rep.Sample, &info) == nil {
			h.Sample = &info
		}
	}
	var buf bytes.Buffer // render fully first so a template error is a clean 500
	if err := reportTmpl.Execute(&buf, h); err != nil {
		writeErr(w, 500, "report: "+err.Error())
		return
	}
	w.Header().Set("Content-Security-Policy", reportCSP)
	w.Header().Set("Content-Disposition", `attachment; filename="cherry-`+id+`.html"`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}
