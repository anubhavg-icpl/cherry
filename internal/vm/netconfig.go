// Persistent per-OS network identity (config/net.json).
//
// Invariants:
//   - File shape is [ {os: ip}, {os: mac} ] (compatible with the Python app).
//   - Load restores BOTH maps and Save writes both. The Python version dropped
//     MACs on reload, so a recreated network got a new bridge MAC each boot.
//   - Save is atomic (temp file + rename): a crash must not truncate the only
//     record of a VM's IP, since the transient libvirt network is rebuilt from it.
package vm

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type netConfig struct {
	IP  map[string]string
	MAC map[string]string
}

func loadNetConfig(path string) (netConfig, error) {
	nc := netConfig{IP: map[string]string{}, MAC: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nc, nil
	}
	if err != nil {
		return nc, err
	}
	var pair []map[string]string
	if err := json.Unmarshal(data, &pair); err != nil {
		return nc, fmt.Errorf("%s: %w", path, err)
	}
	if len(pair) != 2 {
		return nc, fmt.Errorf("%s: want [ips, macs], got %d elements", path, len(pair))
	}
	for k, v := range pair[0] {
		nc.IP[k] = v
	}
	for k, v := range pair[1] {
		nc.MAC[k] = v
	}
	return nc, nil
}

func (nc netConfig) save(path string) error {
	data, err := json.Marshal([]map[string]string{nc.IP, nc.MAC})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// randomMAC returns a locally-administered QEMU-prefixed (52:54:00) address.
func randomMAC() (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", b[0]&0x7f, b[1], b[2]), nil
}
