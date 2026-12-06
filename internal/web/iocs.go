// iocs.go: GET /api/sessions/{id}/iocs, the analyst UI's IOCs tab.
//
// Invariants:
//   - The values are export.Collect's, over the same View the STIX and MISP
//     exports use, so the tab, the HTML report and the exports can never
//     list different indicators (public addresses only, local names
//     dropped, deduplicated and sorted: see internal/export/iocs.go).
//   - Network values carry their defanged form from export.Defang, so the
//     page has no defang rule of its own to drift from the report's.
//   - ?at= cuts the view like /view (replay slider); absent = everything.
package web

import (
	"net/http"

	"github.com/anubhavg-icpl/cherry/internal/export"
)

// IOCValue is one network indicator, as seen and defanged.
type IOCValue struct {
	Value    string `json:"value"`
	Defanged string `json:"defanged"`
	// Note says where the value comes from when that is more than the run's
	// traffic: a C2 server named by a malware configuration (#39). Text
	// only; omitted otherwise.
	Note string `json:"note,omitempty"`
}

// IOCFile is a hashed file: the sample, one of its zip entries, or a drop.
type IOCFile struct {
	Name           string `json:"name"`
	SHA256         string `json:"sha256"`
	SHA1           string `json:"sha1,omitempty"` // the sample's only
	MD5            string `json:"md5,omitempty"`
	Dropped        bool   `json:"dropped"`
	FromSampleFile bool   `json:"from_sample_file"`
}

// IOCList is the endpoint's JSON. Slices are never null, so the page can
// iterate without guards.
type IOCList struct {
	Session string     `json:"session"`
	Sample  string     `json:"sample"`
	Files   []IOCFile  `json:"files"`
	IPs     []IOCValue `json:"ips"`
	Domains []IOCValue `json:"domains"`
	URLs    []IOCValue `json:"urls"`
}

func iocList(id string, io export.IOCs) IOCList {
	vals := func(in []string) []IOCValue {
		out := make([]IOCValue, 0, len(in))
		for _, v := range in {
			out = append(out, IOCValue{Value: v, Defanged: export.Defang(v), Note: io.C2Note(v)})
		}
		return out
	}
	l := IOCList{Session: id, Sample: io.Sample, Files: make([]IOCFile, 0, len(io.Files)),
		IPs: vals(io.IPs), Domains: vals(io.Domains), URLs: vals(io.URLs)}
	for _, f := range io.Files {
		l.Files = append(l.Files, IOCFile{Name: f.Name, SHA256: f.SHA256, SHA1: f.SHA1, MD5: f.MD5, Dropped: f.Dropped, FromSampleFile: f.FromSampleFile})
	}
	return l
}

func (s *Server) handleIOCs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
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
	until, ok := s.cutoff(w, r, events[0].TS)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, iocList(id, export.Collect(s.d.Builder.Build(events, until))))
}
