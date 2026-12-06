// Package capa asks Mandiant's capa what an executable can do (#33): its
// capabilities ("encrypt data using RC4", "get hostname"), each mapped to
// ATT&CK and the Malware Behavior Catalog (MBC), read from the binary
// itself, not from watching it run.
//
// capa (Apache-2.0) runs as a separate process, `capa -j <file>`, with its
// bundled rules. Invariants:
//   - Only PE and ELF files are analysed (IsExecutable): capa's other
//     inputs (shellcode, sandbox reports) would misread a dropped text file.
//   - One file at a time, each bounded by fileTimeout: capa's vivisect
//     backend can take minutes on a large PE, and analyses must not pile up
//     on the host. Callers queue (Queue) instead of waiting in a request.
//   - Output contract: capa's JSON result document; rules with meta.lib
//     set are internal building blocks ("contain loop") and are dropped.
package capa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/anubhavg-icpl/cherry/internal/toolenv"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

const fileTimeout = 3 * time.Minute

// Capability is one capa rule that matched.
type Capability struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	ATTACK    []string `json:"attack,omitempty"` // "T1082 System Information Discovery"
	MBC       []string `json:"mbc,omitempty"`    // "E1082 Discovery::System Information Discovery"
}

// IsExecutable reports whether the file starts like a PE ("MZ") or an ELF.
func IsExecutable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4)
	n, _ := io.ReadFull(f, b)
	return (n >= 2 && b[0] == 'M' && b[1] == 'Z') || (n == 4 && bytes.Equal(b, []byte("\x7fELF")))
}

// Runner runs capa.
type Runner struct{ Exe string }

// Analyze returns the file's capabilities, sorted by name.
func (r Runner) Analyze(ctx context.Context, path string) ([]Capability, error) {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Exe, "-j", path)
	cmd.Env = toolenv.Env() // a service has no HOME: yr crashes without one
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("capa: %v: %s", err, lastLine(stderr.String()))
	}
	return parse(out)
}

func parse(out []byte) ([]Capability, error) {
	var doc struct {
		Rules map[string]struct {
			Meta struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
				Lib       bool   `json:"lib"`
				Attack    []struct {
					ID        string `json:"id"`
					Technique string `json:"technique"`
					Sub       string `json:"subtechnique"`
				} `json:"attack"`
				MBC []struct {
					ID        string `json:"id"`
					Objective string `json:"objective"`
					Behavior  string `json:"behavior"`
					Method    string `json:"method"`
				} `json:"mbc"`
			} `json:"meta"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("capa output: %v", err)
	}
	caps := []Capability{}
	for key, r := range doc.Rules {
		if r.Meta.Lib {
			continue
		}
		c := Capability{Name: r.Meta.Name, Namespace: r.Meta.Namespace}
		if c.Name == "" {
			c.Name = key
		}
		for _, a := range r.Meta.Attack {
			name := a.Technique
			if a.Sub != "" {
				name += ": " + a.Sub
			}
			c.ATTACK = append(c.ATTACK, a.ID+" "+name)
		}
		for _, m := range r.Meta.MBC {
			parts := []string{m.Objective, m.Behavior}
			if m.Method != "" {
				parts = append(parts, m.Method)
			}
			c.MBC = append(c.MBC, m.ID+" "+strings.Join(parts, "::"))
		}
		caps = append(caps, c)
	}
	sort.Slice(caps, func(i, j int) bool { return caps[i].Name < caps[j].Name })
	return caps, nil
}

// Queue analyses files one at a time in the background and hands each
// result to Done. Enqueue never blocks: past the backlog limit a file is
// skipped (logged), so a sample dropping thousands of binaries cannot
// queue hours of analysis.
type Queue struct {
	jobs chan job
	Logf func(string, ...any)
}

type job struct{ session, path, sha string }

// NewQueue starts the worker; it stops when ctx ends.
func NewQueue(ctx context.Context, r Runner, backlog int, done func(session, sha string, caps []Capability), logf func(string, ...any)) *Queue {
	q := &Queue{jobs: make(chan job, backlog), Logf: logf}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case j := <-q.jobs:
				caps, err := r.Analyze(ctx, j.path)
				if err != nil {
					q.Logf("capa: %s: %v", j.sha, err)
					continue
				}
				done(j.session, j.sha, caps)
			}
		}
	}()
	return q
}

// Enqueue schedules path (content sha) for analysis in session. Files that
// are not PE or ELF are ignored.
func (q *Queue) Enqueue(session, path, sha string) {
	if !IsExecutable(path) {
		return
	}
	select {
	case q.jobs <- job{session, path, sha}:
	default:
		q.Logf("capa: backlog full, %s not analysed", sha)
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
