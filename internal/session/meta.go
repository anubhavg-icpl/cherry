// meta.go: analyst labels for a session, and deleting one (#22).
//
// Format: <id>.meta.json next to <id>.jsonl, {"name": "...", "tags": [...]},
// written to a temp file and renamed so a crash never leaves half a file.
// The event log stays append-only and untouched by labels: a report or
// replay is the same whatever the analyst names the session.
//
// Rules (enforced here so every caller gets them):
//   - name: at most MaxNameRunes, no control characters; "" clears it.
//   - tags: at most MaxTags, each 1..MaxTagLen of [a-z0-9._-], lower-cased,
//     de-duplicated, in the order given.
//   - The active session cannot be deleted (the guest is still posting).
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxNameRunes = 100
	MaxTags      = 10
	MaxTagLen    = 32
)

var (
	ErrNotFound = errors.New("session: no such session")
	ErrActive   = errors.New("session: the running session cannot be deleted; stop it first")
	ErrInvalid  = errors.New("invalid labels")
)

// Meta is what the analyst set on a session.
type Meta struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// CleanMeta validates and normalises m.
func CleanMeta(m Meta) (Meta, error) {
	m.Name = strings.TrimSpace(m.Name)
	if utf8.RuneCountInString(m.Name) > MaxNameRunes || !utf8.ValidString(m.Name) {
		return Meta{}, fmt.Errorf("name must be at most %d characters", MaxNameRunes)
	}
	if strings.IndexFunc(m.Name, unicode.IsControl) >= 0 {
		return Meta{}, errors.New("name must not contain control characters")
	}
	tags, seen := []string{}, map[string]bool{}
	for _, t := range m.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || len(t) > MaxTagLen || strings.Trim(t, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
			return Meta{}, fmt.Errorf("tag %q: use 1 to %d of a-z 0-9 . _ -", t, MaxTagLen)
		}
		if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	if len(tags) > MaxTags {
		return Meta{}, fmt.Errorf("at most %d tags", MaxTags)
	}
	m.Tags = tags
	return m, nil
}

func (s *Store) metaPath(id string) string { return filepath.Join(s.dir, id+".meta.json") }

// SetMeta replaces the labels of a recorded session.
func (s *Store) SetMeta(id string, m Meta) (Meta, error) {
	if !validID(id) {
		return Meta{}, ErrNotFound
	}
	m, err := CleanMeta(m)
	if err != nil {
		return Meta{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.path(id)); err != nil {
		return Meta{}, ErrNotFound
	}
	b, _ := json.Marshal(m)
	tmp, err := os.CreateTemp(s.dir, "meta-*.part")
	if err != nil {
		return Meta{}, err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return Meta{}, err
	}
	if err := tmp.Close(); err != nil {
		return Meta{}, err
	}
	return m, os.Rename(tmp.Name(), s.metaPath(id))
}

// readMeta returns the labels, or empty ones when unset or unreadable.
func (s *Store) readMeta(id string) Meta {
	m := Meta{Tags: []string{}}
	b, err := os.ReadFile(s.metaPath(id))
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Meta{Tags: []string{}}
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	return m
}

// Delete removes a session's event log and labels. Files it does not own
// (screenshots) are the caller's to remove.
func (s *Store) Delete(id string) error {
	if !validID(id) {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active && s.current == id {
		return ErrActive
	}
	if err := os.Remove(s.path(id)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	if err := os.Remove(s.metaPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
