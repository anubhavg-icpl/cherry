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

# Host binary plus the guest agents it serves at /agent.exe and /agent-linux.
# The Linux agent is static (CGO_ENABLED=0) so one binary runs on every
# distribution of both families.
build:
    go build -o cherry ./cmd/cherry
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent.exe ./cmd/cherry-agent
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent-linux ./cmd/cherry-agent
