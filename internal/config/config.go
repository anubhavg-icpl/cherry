// Package config holds every path, port and tunable of Cherry in one place.
//
// Invariants:
//   - All paths are derived from Root (the repo checkout). The binary is run
//     from, or pointed at, the repo root because db/, disks/ and bin/ ship
//     with it.
//   - GuestPort (8000) and the bridge name (cherry0) are a wire contract with
//     the guest agent (internal/agent) and the firewall (internal/firewall);
//     change them together.
//   - ScreenPort (5900) is the same kind of contract in the other direction:
//     the host connects to it on the guest. The Windows agent listens there,
//     a Linux desktop image's VNC server must too, and the security group
//     opens exactly this port from the host (docs/REMOTE-GUESTS.md).
package config

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/joho/godotenv"
)

// Fixed contract values. See package doc before changing any of them.
const (
	GuestPort    = 8000             // guest-facing HTTP API; used by internal/agent and opened by internal/firewall
	ProxyPort    = 8080             // transparent MITM proxy; internal/firewall redirects guest 80/443 here
	DNSPort      = 8053             // DNS recorder (capture.DNSProxy); internal/firewall redirects guest udp/tcp 53 here
	VNCPort      = 5901             // fixed VNC display of the sandbox VM (libvirt mode: loopback on the host)
	ScreenPort   = 5900             // remote guests: the guest's screen server (RFB), dialled BY the host; internal/rfb, docs/REMOTE-GUESTS.md
	Bridge       = "cherry0"        // libvirt bridge; internal/firewall keys its rules off this name
	DefaultUI    = "127.0.0.1:5006" // analyst UI: loopback only, never exposed to the guest
	DefaultModel = "qwen2.5:14b"
	DefaultLLM   = "http://localhost:11434/v1" // Ollama's OpenAI-compatible endpoint
	LibvirtURI   = "qemu:///system"
)

// Config is resolved once at startup and passed by value.
type Config struct {
	Root   string // repo root; every path below hangs off it
	UIAddr string // CHERRY_UI_ADDR, default DefaultUI
	Model  string // MODEL, default DefaultModel
	LLMURL string // OLLAMA_URL, default DefaultLLM
	OpenUI bool   // open a browser on start (CHERRY_NO_BROWSER=1 disables)
}

// Load reads <root>/.env (optional) and the environment. Real env vars win
// over .env, matching godotenv.Load semantics.
func Load(root string) (Config, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return Config{}, err
	}
	if err := godotenv.Load(filepath.Join(abs, ".env")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Config{}, err
	}
	return Config{
		Root:   abs,
		UIAddr: env("CHERRY_UI_ADDR", DefaultUI),
		Model:  env("MODEL", DefaultModel),
		LLMURL: env("OLLAMA_URL", DefaultLLM),
		OpenUI: os.Getenv("CHERRY_NO_BROWSER") != "1",
	}, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (c Config) p(parts ...string) string {
	return filepath.Join(append([]string{c.Root}, parts...)...)
}

func (c Config) SessionsDir() string             { return c.p("db", "sessions") }
func (c Config) ScreenshotsDir(id string) string { return c.p("db", "sessions", "screenshots", id) }
func (c Config) DropsDir(id string) string       { return c.p("db", "sessions", "drops", id) } // guest-uploaded files by SHA-256 (#18)
func (c Config) PCAPDir(id string) string        { return c.p("db", "sessions", "pcap", id) }  // the run's packets, run.pcapng (#29)
func (c Config) CurrentZip() string              { return c.p("db", "current.zip") }           // sample served to the guest at /download
func (c Config) CurrentAutorun() string          { return c.p("db", "current.autorun") }       // entry the guest starts at GET /autorun; absent = none
func (c Config) CurrentURL() string              { return c.p("db", "current.url") }           // URL run served at /url (#19); absent on file runs
func (c Config) GeoDB() string                   { return c.p("db", "GeoLite2-Country.mmdb") }
func (c Config) Countries() string               { return c.p("db", "countries.json") }
func (c Config) MsftCSV() string                 { return c.p("db", "msft-public-ips.csv") }
func (c Config) DisksDir() string                { return c.p("disks") }
func (c Config) NetConfig() string               { return c.p("config", "net.json") }
func (c Config) CADir() string                   { return c.p("config", "ca") }             // MITM root CA, generated on first run
func (c Config) YaraDir() string                 { return c.p("rules", "yara") }            // the analyst's YARA rules, any layout (#31)
func (c Config) SuricataDir() string             { return c.p("rules", "suricata") }        // the analyst's Suricata rules (#30)
func (c Config) SuricataRules() string           { return c.p("config", "suricata.rules") } // SuricataDir joined at startup
func (c Config) YaraCompiled() string            { return c.p("config", "yara.yarc") }      // YaraDir compiled at startup
// AgentExe is the Windows guest agent served at /agent.exe; `just build` makes it.
func (c Config) AgentExe() string { return c.p("bin", "cherry-agent.exe") }

// AgentLinux is the Linux guest agent (amd64, static) served at /agent-linux.
func (c Config) AgentLinux() string { return c.p("bin", "cherry-agent-linux") }
