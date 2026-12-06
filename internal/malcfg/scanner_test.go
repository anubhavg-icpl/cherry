package malcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recorded struct {
	id, typ string
	data    []byte
}

// scanRig is a Scanner whose events and log lines land in slices.
type scanRig struct {
	*Scanner
	events *[]recorded
	logs   *[]string
}

// newRig: recordErr, when set, is asked about each Record call (numbered from 0).
func newRig(recordErr func(call int) error) scanRig {
	var events []recorded
	var logs []string
	calls := 0
	s := &Scanner{
		Record: func(id, typ string, data []byte) error {
			call := calls
			calls++
			if recordErr != nil {
				if err := recordErr(call); err != nil {
					return err
				}
			}
			events = append(events, recorded{id, typ, append([]byte{}, data...)})
			return nil
		},
		Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	}
	return scanRig{s, &events, &logs}
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "content")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const sumA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestScanRecordsOneHostWrittenEventPerConfiguration(t *testing.T) {
	r := newRig(nil)
	r.Scan("sess1", writeFile(t, remcosPE(true, testBlob(t)).File), sumA)
	if len(*r.events) != 1 {
		t.Fatalf("events = %d, want 1 (logs %v)", len(*r.events), *r.logs)
	}
	ev := (*r.events)[0]
	if EventType != "malconfig" { // guestapi.hostOnly and analysis.Build key on this literal
		t.Errorf("EventType = %q", EventType)
	}
	if ev.id != "sess1" || ev.typ != EventType {
		t.Errorf("event = %q %q", ev.id, ev.typ)
	}
	var c Config
	if err := json.Unmarshal(ev.data, &c); err != nil {
		t.Fatal(err)
	}
	if c.SHA256 != sumA || c.Family != "Remcos" || len(c.C2) != 2 || c.C2[0].Host != "203.0.113.7" {
		t.Errorf("config = %+v", c)
	}
	if len(*r.logs) != 1 || !strings.Contains((*r.logs)[0], "Remcos") {
		t.Errorf("logs = %v", *r.logs)
	}
}

// YARA's family reaches the scanner through Named. Without it a dump is not
// even read; with it, it is searched.
func TestScanSearchesADumpOnlyWhenYaraNamedItsFamily(t *testing.T) {
	dump := writeFile(t, dumpReordered(remcosPE(true, testBlob(t))))
	r := newRig(nil)
	r.Scan("s", dump, sumA)
	if len(*r.events) != 0 {
		t.Fatalf("a dump nobody named was searched: %d events", len(*r.events))
	}
	r.Named("s", sumA, []string{"Remcos"})
	r.Scan("s", dump, sumA)
	if len(*r.events) != 1 {
		t.Fatalf("a dump YARA named Remcos: %d events (logs %v)", len(*r.events), *r.logs)
	}
	// The name was for one Scan: a later scan of the same content (another
	// drop of it) must not search it again.
	r.Scan("s", dump, sumA)
	if len(*r.events) != 1 {
		t.Fatalf("Named outlived its Scan: %d events", len(*r.events))
	}
}

func TestNamedBelongsToOneSessionAndOneContent(t *testing.T) {
	dump := writeFile(t, dumpReordered(remcosPE(true, testBlob(t))))
	r := newRig(nil)
	r.Named("s1", sumA, []string{"Remcos"})
	r.Scan("s2", dump, sumA)                    // another session, same content
	r.Scan("s1", dump, strings.Repeat("b", 64)) // same session, other content
	if len(*r.events) != 0 {
		t.Fatalf("a name leaked across sessions or contents: %d events", len(*r.events))
	}
}

func TestNamedMemoIsBounded(t *testing.T) {
	r := newRig(nil)
	for i := 0; i < 5*maxNamed; i++ {
		r.Named("s", fmt.Sprintf("%064d", i), []string{"Remcos"})
	}
	if n := len(r.names); n > maxNamed {
		t.Fatalf("memo holds %d entries, want at most %d", n, maxNamed)
	}
}

func TestScanSkipsContentThatIsNotAPEWithoutReadingItWhole(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(48 << 20); err != nil { // sparse: reading it all would be visible to the test timer only
		t.Fatal(err)
	}
	f.Close()
	if data, err := readContent(p, false); data != nil || err != nil {
		t.Fatalf("readContent(non-PE, unwanted) = %d bytes, %v", len(data), err)
	}
	if data, err := readContent(p, true); err != nil || len(data) != 48<<20 {
		t.Fatalf("readContent(non-PE, wanted) = %d bytes, %v", len(data), err)
	}
	r := newRig(nil)
	r.Scan("s", p, sumA)
	if len(*r.events)+len(*r.logs) != 0 {
		t.Fatalf("events %d, logs %v", len(*r.events), *r.logs)
	}
}

func TestReadContentRefusesEmptyAndOversizedFiles(t *testing.T) {
	if data, err := readContent(writeFile(t, nil), true); data != nil || err != nil {
		t.Errorf("empty: %d bytes, %v", len(data), err)
	}
	p := filepath.Join(t.TempDir(), "huge")
	f, _ := os.Create(p)
	f.Truncate(MaxInput + 1)
	f.Close()
	if data, err := readContent(p, true); data != nil || err != nil {
		t.Errorf("oversized: %d bytes, %v", len(data), err)
	}
}

func TestScanLogsAnUnreadableFileAndRecordsNothing(t *testing.T) {
	r := newRig(nil)
	r.Scan("s", filepath.Join(t.TempDir(), "missing"), sumA)
	if len(*r.events) != 0 || len(*r.logs) != 1 {
		t.Fatalf("events %d, logs %v", len(*r.events), *r.logs)
	}
}

// One failed append (a session that was deleted) must not lose the others.
func TestScanRecordsTheOtherConfigurationsWhenOneAppendFails(t *testing.T) {
	a := remcosPE(true, testBlob(t))
	b := peWith(true, []testRes{{typ: 10, name: "SETTINGS", data: settingsBlob(t, keyOf(9),
		remcosPlain(testDelim, map[int][]byte{fC2: []byte("other.example.net:1234:1")}))}})
	dump := writeFile(t, append(dumpMapped(a, 0), dumpMapped(b, 0)...))
	r := newRig(func(call int) error {
		if call == 0 {
			return errors.New("session gone")
		}
		return nil
	})
	r.Named("s", sumA, []string{"remcos"})
	r.Scan("s", dump, sumA)
	if len(*r.events) != 1 {
		t.Fatalf("events = %d, want the second configuration (logs %v)", len(*r.events), *r.logs)
	}
	var c Config
	if err := json.Unmarshal((*r.events)[0].data, &c); err != nil || c.C2[0].Host != "other.example.net" {
		t.Errorf("recorded %+v, %v", c, err)
	}
	if len(*r.logs) != 2 || !strings.Contains((*r.logs)[0], "session gone") {
		t.Errorf("logs = %v", *r.logs)
	}
}
