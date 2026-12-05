# Changelog

All notable changes to Cherry. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Go implementation: one host binary (`cherry`) and one guest agent
  (`cherry-agent`, a Windows service), no Python, PowerShell or shell scripts.
- Host-side transparent MITM proxy with its own root CA for guest HTTP(S).
- `cherry firewall`: nftables isolation for the guest network.
- libvirt over its RPC protocol (no cgo), with snapshots and screenshots.
- Analyst UI: Run, Activity and Process tree tabs, live updates, replay with a
  time slider, structured event details, AI verdicts, dark theme, phone layout.
- Tests for every package, a whole-stack test and a browser-driven end-to-end
  test (`just e2e`); CI on every push.

### Fixed
- The UI refuses cross-site requests and DNS-rebound host names, so another
  web page cannot start a run or read sessions (#12).
- The guest API and MITM proxy accept only connections from the VM networks;
  LAN hosts can no longer post events or use the proxy (#11).
- Replay at second N now includes every event labelled "+N s".
- The first VM screenshot is taken when a run starts, not 3 seconds later.
- Guest DHCP and DNS are allowed through the firewall.
