# Cherry — agent guide

Local malware sandbox, all Go. The host (`cmd/cherry`) drives a Windows KVM
guest through libvirt, receives process/registry/TCP telemetry from the guest
agent (`cmd/cherry-agent`, a Windows service), decrypts guest HTTP(S) with a
host-side transparent MITM proxy, isolates the guest with nftables, and shows
everything live and as replay in a loopback web UI. No cgo, no scripts.

## Commands

| What | Command |
|---|---|
| Build both binaries | `just build` (`cherry` + `bin/cherry-agent.exe`, GOOS=windows) |
| Run (repo root) | `./cherry` (needs libvirt socket access and `qemu-img`; `vncviewer` optional) |
| Guest isolation | `sudo ./cherry firewall [-wan IF] [-net CIDR] [-remove]` |
| Full gate | `just check` = `gofmt -l .` (empty), `go vet ./...`, Windows vet of the agent, `go test -race ./...` |
| Browser e2e | `just e2e` (needs Chromium/Chrome; saves step screenshots) |
| CI | `.github/workflows/ci.yml` runs the gate + build on every push and PR |

## Layout

| Path | Owns |
|---|---|
| `cmd/cherry` | host wiring, signal handling, `firewall` subcommand dispatch |
| `cmd/cherry-agent` | guest CLI: `install`, `uninstall`, `run` |
| `internal/config` | every path, port and env var (`MODEL`, `OLLAMA_URL`, `CHERRY_UI_ADDR`, `CHERRY_NO_BROWSER`) |
| `internal/session` | session lifecycle + `db/sessions/<uuid>.jsonl`; the ONLY writer of session files |
| `internal/guestapi` | `:8000` API the agent talks to (wire contract in its doc comment) |
| `internal/agent` | guest logic; OS code only in `*_windows.go` behind `sources.go` interfaces |
| `internal/netguard` | listener filter: VM networks only on :8000 / :8080 |
| `internal/capture` | `:8080` transparent MITM proxy + root CA in `config/ca/` |
| `internal/firewall` | nftables table `inet cherry` (pure `Ruleset` + thin netlink apply) |
| `internal/vm` | libvirt (go-libvirt RPC), domain/network XML, snapshots, screenshots |
| `internal/analysis` | events → UI cards; GeoIP, exclusion lists. Pure, no network |
| `internal/ai` | Ollama via the OpenAI-compatible API |
| `internal/web` | `127.0.0.1:5006` UI: JSON API + one embedded `static/index.html` |
| `internal/e2e` | whole-stack tests; `browser_test.go` drives the real UI in headless Chromium through the API to the real agent loop (fakes: libvirt, Windows OS readings, LLM). Skips without Chromium; `CHERRY_E2E_ARTIFACTS=dir` saves step screenshots |

## Landmines

- **Host ↔ agent wire contract** (`internal/guestapi` doc comment): port 8000,
  `/currentsession` returning exactly `no`, and the event field names that
  `internal/analysis` reads. `TestPostedPayloadFieldNamesMatchHostAnalysis`
  guards the field names; change both sides together.
- **Windows-only code does not compile on Linux.** `go vet ./...` on Linux
  skips `*_windows.go`; run the GOOS=windows vet in `just check` after touching
  the agent.
- **Guest API and proxy accept only guest -> host traffic** (`internal/netguard`):
  they listen on all addresses but close any connection that is not from a VM
  network to the host's address on it (`vm.Manager.GuestNets`). Tests that
  dial these ports must use a guarded listener or the handlers directly.
- **Bridge `cherry0`, ports 8000/8080** are keyed in `internal/config`,
  `internal/firewall` and the VM network XML. The firewall must be applied
  after every boot or guest HTTP is not captured.
- **The MITM CA is baked into the VM snapshot.** Deleting `config/ca/` means
  re-running the agent install in the guest and re-taking "Save snapshot".
- **The UI refuses other sites** (`web.Server.ServeHTTP`): Host must be an IP
  literal or `localhost` (anti DNS rebinding, 421), and POSTs must be
  same-origin (`http.CrossOriginProtection`, 403). Tests built with
  `httptest.NewRequest` must set a local Host (the web env helper does).
- **Event data is attacker-controlled** (malware in the guest writes it). The
  UI renders it with `textContent` only; analysis never resolves guest-supplied
  hostnames (DNS leaks and stalls).
- **Firewall netns tests** run in an `unshare -Urn` child when not root and
  report a child PASS as SKIP; a child failure fails the test.
- **Session files** are JSONL with millisecond `ts`. Older formats are not read.
- `db/` data files ship in git and are required at start (`checkRequirements`).
- **Licensing:** Cherry is MIT OR Apache-2.0. `NOTICE` must keep the original
  BSD-3-Clause notice (Cherry derives from a Python project by Lyam Zambaz) and
  the MaxMind GeoLite2 attribution. Never delete or trim it.
- Local settings live in `.env` (gitignored); document new keys in `.env.example`.
