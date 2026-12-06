// Package ids runs Suricata over a finished run's packet capture (#30).
//
// Suricata is GPL-2.0 and runs as a separate process (`suricata -r`), never
// linked. Its rules are the analyst's: every *.rules file under the rules
// folder (config.SuricataDir), e.g. Emerging Threats Open, is concatenated
// into one file at startup (Prepare) so one -S names them all. Cherry ships
// no rules, so their licences stay the analyst's business.
//
// Invariants:
//   - Offline replay of the PCAP, after the run: the capture (internal/pcap)
//     needs no root, and neither does `suricata -r`, so Cherry still runs
//     unprivileged. The cost is that alerts appear when the run stops.
//   - Bounded: one run's analysis has a deadline, and at most maxAlerts
//     alerts are kept, so a noisy rule over a flood cannot bloat the session.
//   - The output contract is Suricata's EVE JSON (eve.json in the log dir):
//     one object per line; only event_type "alert" is read.
package ids

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/anubhavg-icpl/cherry/internal/toolenv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	runTimeout = 10 * time.Minute
	maxAlerts  = 2000
)

// Alert is one Suricata alert, as recorded in the session ("ids" event).
type Alert struct {
	TS        int64  `json:"TS"` // unix ms of the packet that fired it
	SID       int64  `json:"SID"`
	Rev       int64  `json:"Rev"`
	Signature string `json:"Signature"`
	Category  string `json:"Category"`
	Severity  int    `json:"Severity"` // 1 = highest
	Proto     string `json:"Proto"`
	AppProto  string `json:"AppProto,omitempty"`
	Src       string `json:"Src"` // ip:port
	Dst       string `json:"Dst"`
	Host      string `json:"Host,omitempty"` // HTTP host, TLS SNI or DNS query, when Suricata logged it
	URL       string `json:"URL,omitempty"`
}

// Prepare concatenates every *.rules file under dir (sorted, recursively)
// into out and reports how many files it used; zero means no rules.
func Prepare(dir, out string) (int, error) {
	var files []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".rules") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) == 0 {
		return 0, nil
	}
	sort.Strings(files)
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".rules-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			tmp.Close()
			return 0, err
		}
		_, err = io.Copy(tmp, f)
		f.Close()
		tmp.WriteString("\n")
		if err != nil {
			tmp.Close()
			return 0, err
		}
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	return len(files), os.Rename(tmp.Name(), out)
}

// Runner runs Suricata with one rules file.
type Runner struct {
	Exe   string // path to suricata
	Rules string // Prepare's output
}

// Alerts replays pcap through Suricata and returns its alerts in time order.
func (r Runner) Alerts(ctx context.Context, pcap string) ([]Alert, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	logDir, err := os.MkdirTemp("", "cherry-ids-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(logDir)
	// -k none: checksums are often wrong on a capture taken on the host
	// (offloading); a rule must not miss a packet for it.
	cmd := exec.CommandContext(ctx, r.Exe, "-r", pcap, "-l", logDir, "-S", r.Rules, "-k", "none", "--runmode", "single")
	cmd.Env = toolenv.Env() // a service has no HOME: yr crashes without one
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("suricata: %v: %s", err, tail(out, 4))
	}
	f, err := os.Open(filepath.Join(logDir, "eve.json"))
	if err != nil {
		return nil, fmt.Errorf("suricata wrote no eve.json (is eve-log enabled in its suricata.yaml?): %w", err)
	}
	defer f.Close()
	return parseEVE(f)
}

func parseEVE(r io.Reader) ([]Alert, error) {
	var out []Alert
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() && len(out) < maxAlerts {
		var e struct {
			Timestamp string `json:"timestamp"`
			EventType string `json:"event_type"`
			SrcIP     string `json:"src_ip"`
			SrcPort   int    `json:"src_port"`
			DestIP    string `json:"dest_ip"`
			DestPort  int    `json:"dest_port"`
			Proto     string `json:"proto"`
			AppProto  string `json:"app_proto"`
			Alert     struct {
				SID       int64  `json:"signature_id"`
				Rev       int64  `json:"rev"`
				Signature string `json:"signature"`
				Category  string `json:"category"`
				Severity  int    `json:"severity"`
			} `json:"alert"`
			HTTP struct {
				Hostname string `json:"hostname"`
				URL      string `json:"url"`
			} `json:"http"`
			TLS struct {
				SNI string `json:"sni"`
			} `json:"tls"`
			DNS struct {
				RRName  string `json:"rrname"`
				Queries []struct {
					RRName string `json:"rrname"`
				} `json:"queries"`
			} `json:"dns"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.EventType != "alert" {
			continue
		}
		ts, err := time.Parse("2006-01-02T15:04:05.999999-0700", e.Timestamp)
		if err != nil {
			continue
		}
		host := e.HTTP.Hostname
		if host == "" {
			host = e.TLS.SNI
		}
		if host == "" {
			host = e.DNS.RRName
		}
		if host == "" && len(e.DNS.Queries) > 0 {
			host = e.DNS.Queries[0].RRName
		}
		out = append(out, Alert{
			TS: ts.UnixMilli(), SID: e.Alert.SID, Rev: e.Alert.Rev, Signature: e.Alert.Signature,
			Category: e.Alert.Category, Severity: e.Alert.Severity, Proto: e.Proto, AppProto: e.AppProto,
			Src: fmt.Sprintf("%s:%d", e.SrcIP, e.SrcPort), Dst: fmt.Sprintf("%s:%d", e.DestIP, e.DestPort),
			Host: host, URL: e.HTTP.URL,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, sc.Err()
}

func tail(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
