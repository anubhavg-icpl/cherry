//go:build windows

// service_windows.go: the guest-side installer and Windows service wrapper.
//
// Install is the target of the bootstrap in vm.InstallCommand
// (`cherry-agent.exe install -host <ip>` from an elevated cmd.exe) and must be
// idempotent: re-running it stops the service, replaces the binary, refreshes
// the CA and service arguments, and starts it again.
// The service runs as LocalSystem; it is told the installing user's profile
// (-home) because %USERPROFILE% means nothing to SYSTEM and the analyst looks
// for the sample on that user's Desktop.
package agent

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

// === service wrapper ===

type handler struct{ run func(ctx context.Context) }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.run(ctx); close(done) }()
	s <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case <-done:
			cancel()
			return false, 0
		}
	}
}

// RunAsService runs run under the SCM when the process was started by it.
// handled=false means "not a service": the caller runs in the foreground.
func RunAsService(name string, run func(ctx context.Context)) (handled bool, err error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, err
	}
	return true, svc.Run(name, handler{run})
}

// === install / uninstall ===

// Install performs the full guest setup for the host at hostIP; home is the
// profile whose Desktop receives samples. o's options are written into the
// service's command line; with o.Screen a Windows Firewall rule admits the
// host, and only the host, to the screen port (screen.go), and installing
// again without it closes the port.
func Install(hostIP, home string, o ServiceOptions) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("install must run from an elevated (Administrator) prompt")
	}
	if o.Screen && o.ScreenPasswordFile != "" {
		return fmt.Errorf("-screen and -screen-password-file are two ways to the same thing: pick one")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(os.Getenv("ProgramFiles"), "Cherry", "cherry-agent.exe")

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	existed := err == nil
	if existed {
		defer s.Close()
		if err := stopService(s); err != nil { // a running exe cannot be overwritten
			return err
		}
	}

	if err := copyExe(self, dst); err != nil {
		return err
	}
	if err := trustHostCA(fmt.Sprintf("http://%s:%d/ca.cer", hostIP, config.GuestPort)); err != nil {
		return fmt.Errorf("install host CA: %w", err)
	}

	fwHost := ""
	if o.Screen {
		fwHost = hostIP
	}
	if err := setScreenFirewall(fwHost); err != nil {
		return err
	}

	args := append([]string{"run", "-host", hostIP, "-home", home}, o.Args()...)
	if existed {
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{dst}, args...))
		cfg.StartType = mgr.StartAutomatic
		if err := s.UpdateConfig(cfg); err != nil {
			return err
		}
	} else {
		s, err = m.CreateService(ServiceName, dst, mgr.Config{
			DisplayName: "Cherry Agent",
			Description: "Reports guest activity to the Cherry analysis host.",
			StartType:   mgr.StartAutomatic,
		}, args...)
		if err != nil {
			return err
		}
		defer s.Close()
	}
	return s.Start()
}

// Uninstall stops and deletes the service. The binary stays: it is the running exe.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s: %w", ServiceName, err)
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return err
	}
	removeScreenFirewall()
	return s.Delete()
}

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
	}
	return fmt.Errorf("service %s did not stop within 20s", ServiceName)
}

func copyExe(src, dst string) error {
	if same, _ := sameFile(src, dst); same {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func sameFile(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}

// === CA trust ===

// trustHostCA fetches the host proxy's DER root CA and puts it in the
// LocalMachine ROOT store through crypt32 (what `certutil -addstore root`
// did). Re-adding replaces the existing entry, so it is idempotent.
func trustHostCA(caURL string) error {
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get(caURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", caURL, resp.Status)
	}
	der, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	// Reject a non-certificate (e.g. an HTML error page) before it reaches the trust store.
	if _, err := x509.ParseCertificate(der); err != nil {
		return fmt.Errorf("host returned an invalid certificate: %w", err)
	}
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(ctx)
	name, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return err
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	return windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
}
