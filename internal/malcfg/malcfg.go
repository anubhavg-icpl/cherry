// Package malcfg extracts the embedded configuration (C2 servers, botnet
// name, mutex...) of known malware families from bytes the host stores: the
// submitted sample's files, the files it drops and its process memory dumps
// (#39). Stdlib only.
//
// Invariants:
//   - Every input is hostile. Extractors never panic on any bytes (the fuzz
//     targets call them WITHOUT run's recover), read only inside the input,
//     and bound every walk by a constant. run still recovers around each
//     extractor, so a parser bug costs one family's card, not the host.
//   - Written from published format descriptions only; each family's file
//     cites its sources. No GPL decoder (CAPE, RATDecoders...) was read or
//     ported: Cherry is MIT OR Apache-2.0.
//   - Nothing here resolves a name or opens a connection: a C2 host is data.
//   - Config is a wire contract. Scanner records it as the host-written
//     "malconfig" event (guestapi.hostOnly: a guest must never forge one,
//     it would put the sample's chosen addresses into the exports),
//     analysis/malconfig.go renders it and export.Collect turns its C2
//     servers into IOCs. Change them together.
//
// Adding a family: one file with its Extractor, one entry in extractors.
package malcfg

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// EventType is the session event Scanner records, one per configuration.
const EventType = "malconfig"

const (
	// MaxInput: larger content is not read. Stored drops are at most 32 MiB
	// (guestapi.MaxDrop); the bound keeps Run safe on its own.
	MaxInput   = 64 << 20
	maxConfigs = 8   // configurations returned for one content
	maxC2      = 32  // C2 entries kept per configuration
	maxFields  = 64  // delimited fields read; Remcos' highest known index is 0x38
	maxText    = 512 // runes kept of any string taken from the content
)

// Config is one extracted configuration: the recorded "malconfig" event.
type Config struct {
	SHA256 string `json:"SHA256"` // the stored content it came from; set by Scanner
	Family string `json:"Family"`
	// Source says where in the content it was found (a PE file, or an image
	// inside a memory dump, and in which layout).
	Source string     `json:"Source"`
	C2     []Endpoint `json:"C2"`     // never null
	Fields []Field    `json:"Fields"` // never null; most useful first
}

// Endpoint is one C2 entry.
type Endpoint struct {
	Host string `json:"Host"` // "" when the entry did not parse as host:port
	Port int    `json:"Port"` // 1-65535 whenever Host is set
	TLS  *bool  `json:"TLS,omitempty"`
	Raw  string `json:"Raw"` // the entry as stored (displayable text)
}

// Field is one other configuration value, as displayable text.
type Field struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

// Extractor reads one family's configuration.
type Extractor struct {
	Family string
	// Names are lower-case words that identify the family in what YARA
	// called a file: a match's family or its rule name.
	Names []string
	// Extract returns the family's configurations in data. deep=false: data
	// is a stored file and only a PE file's own image is read (cheap, run on
	// every PE). deep=true: YARA named the family, so data may be a memory
	// dump: PE images anywhere in it are read, in either layout.
	Extract func(data []byte, deep bool) []Config
}

// extractors is the registry, in run order.
var extractors = []Extractor{remcos}

// Families lists the families with an extractor.
func Families() []string {
	out := make([]string, len(extractors))
	for i, x := range extractors {
		out[i] = x.Family
	}
	return out
}

// Run extracts every configuration data holds. Every extractor runs on a
// PE file; on anything else (a memory dump) only the extractors whose
// family YARA named, given as names (family and rule names). The errors
// are recovered panics, for the caller to log.
func Run(data []byte, names []string) ([]Config, []error) {
	return run(extractors, data, names)
}

func run(list []Extractor, data []byte, names []string) (out []Config, errs []error) {
	if len(data) == 0 || len(data) > MaxInput {
		return nil, nil
	}
	isFile := peHeaderAt(data, 0)
	for _, x := range list {
		deep := x.named(names)
		if !isFile && !deep {
			continue
		}
		cfgs, err := safely(x, data, deep)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, c := range cfgs {
			c.Family = x.Family
			if c.C2 == nil {
				c.C2 = []Endpoint{}
			}
			if c.Fields == nil {
				c.Fields = []Field{}
			}
			out = append(out, c)
			if len(out) == maxConfigs {
				return out, errs
			}
		}
	}
	return out, errs
}

func safely(x Extractor, data []byte, deep bool) (cfgs []Config, err error) {
	defer func() {
		if r := recover(); r != nil {
			cfgs, err = nil, fmt.Errorf("malcfg: %s extractor panicked: %v", x.Family, r)
		}
	}()
	return x.Extract(data, deep), nil
}

func (x Extractor) named(names []string) bool {
	for _, n := range names {
		n = strings.ToLower(n)
		for _, w := range x.Names {
			if strings.Contains(n, w) {
				return true
			}
		}
	}
	return false
}

// maxLfanew bounds where a PE header may sit behind its MZ: real linkers put
// it within the first KiB, and a loose bound makes random "MZ" bytes in a
// memory dump pass as images.
const maxLfanew = 0x1000

// peHeaderAt reports whether b holds MZ at base and "PE\0\0" where its
// e_lfanew points: the two checks every PE reader makes first.
func peHeaderAt(b []byte, base int) bool {
	if base < 0 || uint64(base)+0x40 > uint64(len(b)) || b[base] != 'M' || b[base+1] != 'Z' {
		return false
	}
	lf := uint64(binary.LittleEndian.Uint32(b[base+0x3c:]))
	if lf < 0x40 || lf > maxLfanew || uint64(base)+lf+4 > uint64(len(b)) {
		return false
	}
	return string(b[uint64(base)+lf:uint64(base)+lf+4]) == "PE\x00\x00"
}
