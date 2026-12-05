// Command attackgen regenerates internal/analysis/attack_matrix.json, the
// ATT&CK Enterprise tactics and technique-to-tactic table behind the matrix
// view (#32), from MITRE's STIX bundle:
//
//	go run ./internal/analysis/attackgen            # from the repo root
//
// Why a generated table and not the bundle: the bundle is ~55 MB; Cherry
// needs a few dozen KB of it (tactic order and names, each technique's name
// and tactics). The source is pinned by release tag AND SHA-256, so the
// table only changes when someone bumps both here on purpose.
//
// Licence: ATT&CK is (c) The MITRE Corporation, reproduced under its
// licence (attack_matrix.LICENSE.txt beside the output, and NOTICE), which
// requires the copyright designation and licence to travel with any copy.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"time"
)

const (
	version = "20.1"
	srcURL  = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v" + version + "/enterprise-attack/enterprise-attack-" + version + ".json"
	srcSHA  = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
	out     = "internal/analysis/attack_matrix.json"
)

// Table is the output format (wire contract with internal/analysis/matrix.go).
type Table struct {
	Version    string               `json:"version"`
	Source     string               `json:"source"`
	Copyright  string               `json:"copyright"`
	Tactics    []Tactic             `json:"tactics"`    // matrix column order (MITRE's tactic_refs)
	Techniques map[string]Technique `json:"techniques"` // by ID, sub-techniques included ("T1547.001")
}

type Tactic struct {
	ID    string `json:"id"`    // "TA0003"
	Short string `json:"short"` // "persistence": the kill-chain phase name techniques refer to
	Name  string `json:"name"`  // "Persistence"
}

type Technique struct {
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"` // Tactic.Short values
}

type extRef struct {
	Source string `json:"source_name"`
	ID     string `json:"external_id"`
}

type object struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Revoked    bool     `json:"revoked"`
	Deprecated bool     `json:"x_mitre_deprecated"`
	Short      string   `json:"x_mitre_shortname"`
	TacticRefs []string `json:"tactic_refs"`
	Refs       []extRef `json:"external_references"`
	Phases     []struct {
		Chain string `json:"kill_chain_name"`
		Phase string `json:"phase_name"`
	} `json:"kill_chain_phases"`
}

func (o object) attackID() string {
	for _, r := range o.Refs {
		if r.Source == "mitre-attack" {
			return r.ID
		}
	}
	return ""
}

func main() {
	c := &http.Client{Timeout: 5 * time.Minute}
	res, err := c.Get(srcURL)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		log.Fatalf("%s: %s", srcURL, res.Status)
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		log.Fatal(err)
	}
	if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != srcSHA {
		log.Fatalf("%s: sha256 %x, pinned %s: refusing a changed source", srcURL, h, srcSHA)
	}
	t, err := build(b)
	if err != nil {
		log.Fatal(err)
	}
	j, _ := json.MarshalIndent(t, "", " ")
	if err := os.WriteFile(out, append(j, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("%s: %d tactics, %d techniques (ATT&CK v%s)", out, len(t.Tactics), len(t.Techniques), version)
}

func build(bundle []byte) (Table, error) {
	var bun struct {
		Objects []object `json:"objects"`
	}
	if err := json.Unmarshal(bundle, &bun); err != nil {
		return Table{}, err
	}
	byID := map[string]object{}
	var matrix *object
	for i, o := range bun.Objects {
		byID[o.ID] = o
		if o.Type == "x-mitre-matrix" && !o.Revoked && !o.Deprecated {
			matrix = &bun.Objects[i]
		}
	}
	if matrix == nil {
		return Table{}, fmt.Errorf("no x-mitre-matrix in the bundle")
	}
	t := Table{Version: version, Source: srcURL, Techniques: map[string]Technique{},
		Copyright: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."}
	for _, ref := range matrix.TacticRefs {
		o := byID[ref]
		t.Tactics = append(t.Tactics, Tactic{ID: o.attackID(), Short: o.Short, Name: o.Name})
	}
	for _, o := range bun.Objects {
		if o.Type != "attack-pattern" || o.Revoked || o.Deprecated {
			continue
		}
		id := o.attackID()
		if id == "" {
			continue
		}
		var tac []string
		for _, p := range o.Phases {
			if p.Chain == "mitre-attack" {
				tac = append(tac, p.Phase)
			}
		}
		sort.Strings(tac)
		t.Techniques[id] = Technique{Name: o.Name, Tactics: tac}
	}
	return t, nil
}
