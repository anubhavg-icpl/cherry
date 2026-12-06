// capa.go: what a dropped executable CAN do, per Mandiant's capa (#33).
//
// cmd/cherry queues each dropped PE/ELF for internal/capa and records the
// result as a host-written "capa" event, {"SHA256": .., "Capabilities":
// [..]}, joined onto every file card with that content. It describes the
// content, not a moment: it is shown whatever the replay position, and its
// event (often written after the run) places no time.
//
// Deliberately NOT in the verdict or the ATT&CK matrix: those say what the
// sample did; capa says what the binary could do. The analyst sees both,
// labelled apart.
package analysis

import (
	"strconv"
	"strings"
)

// CapaCapability is one capability (wire contract with internal/capa.Capability).
type CapaCapability struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	ATTACK    []string `json:"attack,omitempty"`
	MBC       []string `json:"mbc,omitempty"`
}

// CapaEvent is the recorded "capa" event.
type CapaEvent struct {
	SHA256       string           `json:"SHA256"`
	Capabilities []CapaCapability `json:"Capabilities"`
}

func withCapa(c Card, caps []CapaCapability) Card {
	names := make([]string, 0, len(caps))
	for _, k := range caps {
		names = append(names, k.Name)
		v := strings.Join(append(append([]string{}, k.ATTACK...), k.MBC...), "; ")
		if v == "" {
			v = k.Namespace
		}
		c.Detail = append(c.Detail, KV{Key: k.Name, Value: v, Group: "Capabilities (capa, static: not seen running)"})
	}
	c.Fields = append(c.Fields, KV{Key: "Can", Value: trunc(strconv.Itoa(len(caps))+": "+strings.Join(names, ", "), cardValueMax)})
	c.Summary += "Static capabilities (capa): " + strings.Join(names, ", ") + "\n"
	c.Capa = caps
	return c
}
