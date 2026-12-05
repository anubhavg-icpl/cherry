package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func recorded(t *testing.T, s *Store) string {
	t.Helper()
	id, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append("proc", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	return id
}

// #22: labels survive in List, are normalised, and never touch the event log.
func TestLabelsShowInListAndLeaveTheEventLogAlone(t *testing.T) {
	s := NewStore(t.TempDir())
	id := recorded(t, s)
	before, _ := os.ReadFile(s.path(id))
	m, err := s.SetMeta(id, Meta{Name: "  Emotet loader  ", Tags: []string{"Emotet", "dropper", "emotet", " c2 "}})
	if err != nil || m.Name != "Emotet loader" || strings.Join(m.Tags, ",") != "emotet,dropper,c2" {
		t.Fatalf("SetMeta: %+v %v", m, err)
	}
	list, _ := s.List()
	if len(list) != 1 || list[0].Name != "Emotet loader" || len(list[0].Tags) != 3 {
		t.Fatalf("list: %+v", list)
	}
	after, _ := os.ReadFile(s.path(id))
	if string(before) != string(after) {
		t.Fatal("labelling rewrote the event log")
	}
	if m, err := s.SetMeta(id, Meta{}); err != nil || m.Name != "" || m.Tags == nil || len(m.Tags) != 0 {
		t.Fatalf("clearing: %+v %v", m, err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "*.part")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestBadLabelsAreRefused(t *testing.T) {
	s := NewStore(t.TempDir())
	id := recorded(t, s)
	many := make([]string, MaxTags+1)
	for i := range many {
		many[i] = string(rune('a' + i))
	}
	for name, m := range map[string]Meta{
		"long name":     {Name: strings.Repeat("é", MaxNameRunes+1)},
		"control char":  {Name: "a\x1b[31mb"},
		"newline":       {Name: "a\nb"},
		"bad tag char":  {Tags: []string{"<script>"}},
		"empty tag":     {Tags: []string{" "}},
		"long tag":      {Tags: []string{strings.Repeat("a", MaxTagLen+1)}},
		"too many tags": {Tags: many},
	} {
		if _, err := s.SetMeta(id, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.SetMeta(id, Meta{Name: strings.Repeat("é", MaxNameRunes)}); err != nil {
		t.Fatalf("max-length name refused: %v", err)
	}
	if _, err := s.SetMeta("4d6f7a1c-0000-4000-8000-000000000000", Meta{Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown session: %v", err)
	}
	if _, err := s.SetMeta("../../etc/passwd", Meta{Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("path id: %v", err)
	}
}

// Deleting removes the log and labels; the running session is refused
// because the guest is still posting into it.
func TestDeleteRemovesTheSessionButNeverTheRunningOne(t *testing.T) {
	s := NewStore(t.TempDir())
	id := recorded(t, s)
	s.SetMeta(id, Meta{Name: "x"})
	if err := s.Delete(id); !errors.Is(err, ErrActive) {
		t.Fatalf("active delete: %v", err)
	}
	s.Stop()
	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(); len(list) != 0 {
		t.Fatalf("still listed: %+v", list)
	}
	if _, err := os.Stat(s.metaPath(id)); !os.IsNotExist(err) {
		t.Fatalf("labels left behind: %v", err)
	}
	if err := s.Delete(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
