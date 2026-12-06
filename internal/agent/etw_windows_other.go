//go:build windows && !(amd64 || arm64)

package agent

// kernelSources: the ETW structs in etw_windows.go are 64-bit layouts; a
// 32-bit agent polls only.
func kernelSources() (ExecSource, FileWatch) { return nil, nil }
