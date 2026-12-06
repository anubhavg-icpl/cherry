# One gate for humans, agents and CI. The guest agent is vetted for its real
# target (GOOS=windows) because its service, registry and cert-store code only
# compiles there.
check:
    test -z "$(gofmt -l .)" || (gofmt -l . && exit 1)
    go vet ./...
    GOOS=windows GOARCH=amd64 go vet ./cmd/cherry-agent/ ./internal/agent/
    go test -race ./...

# Browser-driven UI -> API -> guest agent -> UI test, saving step screenshots.
e2e dir="docs/screenshots/e2e":
    CHERRY_E2E_ARTIFACTS={{dir}} go test -count=1 -v -run UIToAPI ./internal/e2e/

# Cherry against a REAL Debian guest under QEMU/KVM (internal/e2e/vm_test.go):
# real agent install, sample run typed through the Screen tab, cards from the
# guest. Needs qemu-system-x86_64, /dev/kvm and Chromium; no root or libvirt.
# Downloads a pinned, SHA-512-checked cloud image (~400 MB) once.
# The README's screenshots, from the same real Debian guest as e2e-vm
# (internal/e2e/vm_test.go readmeShots): every tab of the live session.
readme-shots dir="docs/screenshots":
    CHERRY_VM_E2E=1 CHERRY_README_SHOTS={{dir}} go test -count=1 -timeout 20m -run 'RealLinuxVM' ./internal/e2e/

e2e-vm dir="docs/screenshots/e2e-vm":
    CHERRY_VM_E2E=1 CHERRY_E2E_ARTIFACTS={{dir}} go test -count=1 -timeout 20m -v -run 'RealLinuxVM|RealQEMU' ./internal/e2e/

# The whole of Cherry for real (internal/e2e/libvirt_test.go): the cherry
# binary on the system libvirtd, `sudo cherry firewall`, a Debian guest in the
# VM Cherry defines, snapshot/revert, DNS + HTTP + HTTPS capture to the
# internet. Changes this machine while it runs and cleans up after; needs the
# libvirt group, passwordless sudo, xorriso and no existing linux-deb_cherry.
e2e-libvirt dir="docs/screenshots/e2e-libvirt":
    CHERRY_LIBVIRT_E2E=1 CHERRY_E2E_ARTIFACTS={{dir}} go test -count=1 -timeout 25m -v -run RealCherryOnLibvirt ./internal/e2e/

# Host binary plus the guest agents it serves at /agent.exe and /agent-linux.
# The Linux agent is static (CGO_ENABLED=0) so one binary runs on every
# distribution of both families.
build:
    go build -o cherry ./cmd/cherry
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent.exe ./cmd/cherry-agent
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent-linux ./cmd/cherry-agent

# .deb and .rpm of the Linux guest agent in dist/ (packaging/nfpm.yaml). nfpm
# is pinned: a release past the 7-day dependency cooldown, run with go run so
# nothing is installed. The package's postinstall runs `cherry-agent install
# -host auto`, so the Cherry host must be reachable from the guest.
nfpm := "github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0"
package version="0.1.0":
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent-linux ./cmd/cherry-agent
    mkdir -p dist
    CHERRY_VERSION={{version}} go run {{nfpm}} package -f packaging/nfpm.yaml -p deb -t dist/
    CHERRY_VERSION={{version}} go run {{nfpm}} package -f packaging/nfpm.yaml -p rpm -t dist/

# Optional YARA rule pack: CAPEv2's malware-family rules (written for
# unpacked payloads) into <dir>/cape/, next to CAPE's LICENSE and a SOURCE
# stamp. GUARD: the rules are GPL-3.0 and Cherry is MIT/Apache, so they are
# never committed here (rules/yara/ is gitignored); this fetches them as
# runtime data. Pinned to a commit past the 7-day cooldown. cape_sha256 is
# OUR hash of GitHub's tarball of that commit, computed when pinning:
# upstream publishes none. A mismatch (GitHub regenerated the archive, or
# tampering) aborts before anything is extracted; re-pin deliberately.
# Re-running replaces the pack, so a rule dropped upstream goes too.
cape_commit := "76ea2a63cf5a828a51d28d9f1dfbe136d7281734"
cape_sha256 := "dcdf4c6bb923f2418dcd0dd6ce2155a733c769e187c40757573ecc2492f9dfa1"
yara-cape dir="rules/yara":
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --proto '=https' -o "$tmp/cape.tar.gz" "https://codeload.github.com/kevoreilly/CAPEv2/tar.gz/{{cape_commit}}"
    echo "{{cape_sha256}}  $tmp/cape.tar.gz" | sha256sum -c --quiet -
    top="CAPEv2-{{cape_commit}}"
    tar -xzf "$tmp/cape.tar.gz" -C "$tmp" --wildcards "$top/LICENSE" "$top/data/yara/CAPE/*.yar"
    mkdir -p "{{dir}}/cape"
    rm -f "{{dir}}/cape/"*.yar
    install -m 0644 "$tmp/$top/data/yara/CAPE/"*.yar "{{dir}}/cape/"
    install -m 0644 "$tmp/$top/LICENSE" "{{dir}}/cape/LICENSE"
    printf 'CAPEv2 data/yara/CAPE, GPL-3.0 (see LICENSE)\nhttps://github.com/kevoreilly/CAPEv2/tree/%s/data/yara/CAPE\nsha256 of the tarball: %s\n' "{{cape_commit}}" "{{cape_sha256}}" > "{{dir}}/cape/SOURCE"
    if command -v yr >/dev/null; then yr compile --disable-warnings --path-as-namespace -o "$tmp/cape.yarc" "{{dir}}/cape"; fi
    echo "$(ls "{{dir}}/cape/"*.yar | wc -l) CAPE rule files in {{dir}}/cape; restart Cherry to load them"
