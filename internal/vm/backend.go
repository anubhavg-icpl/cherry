// Backend is the only seam to libvirt: Manager never touches go-libvirt types.
//
// Invariants:
//   - Every method returns the libvirt error unchanged except "not found",
//     which is folded into the (exists=false / exists=true) results so callers
//     can branch without importing libvirt error codes.
//   - Unit tests substitute a fake; nothing outside this file needs libvirtd.
package vm

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/digitalocean/go-libvirt"
	"github.com/digitalocean/go-libvirt/socket/dialers"
)

type backend interface {
	domainState(name string) (exists, active bool, err error)
	defineDomain(xml string) error
	startDomain(name string) error
	destroyDomain(name string) error
	createSnapshot(domain, xml string) error
	revertSnapshot(domain, snapshot string) error
	networkExists(name string) (bool, error)
	createNetwork(xml string) error // transient: gone after libvirtd restart/reboot
	screenshot(domain string) (mime string, data []byte, err error)
	defineFilter(name, xml string) error   // nwfilter, created or replaced by name (#34)
	domainXML(name string) (string, error) // the live definition
	close() error
}

type rpcBackend struct{ l *libvirt.Libvirt }

func dialLibvirt() (backend, error) {
	l := libvirt.NewWithDialer(dialers.NewLocal())
	if err := l.ConnectToURI(libvirt.ConnectURI(config.LibvirtURI)); err != nil {
		return nil, err
	}
	return &rpcBackend{l}, nil
}

func isCode(err error, code libvirt.ErrorNumber) bool {
	var e libvirt.Error
	return errors.As(err, &e) && e.Code == uint32(code)
}

func (b *rpcBackend) domainState(name string) (bool, bool, error) {
	d, err := b.l.DomainLookupByName(name)
	if isCode(err, libvirt.ErrNoDomain) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	a, err := b.l.DomainIsActive(d)
	return true, a == 1, err
}

func (b *rpcBackend) defineDomain(xml string) error {
	_, err := b.l.DomainDefineXML(xml)
	return err
}

func (b *rpcBackend) startDomain(name string) error {
	d, err := b.l.DomainLookupByName(name)
	if err != nil {
		return err
	}
	return b.l.DomainCreate(d)
}

func (b *rpcBackend) destroyDomain(name string) error {
	d, err := b.l.DomainLookupByName(name)
	if err != nil {
		return err
	}
	return b.l.DomainDestroy(d)
}

func (b *rpcBackend) createSnapshot(domain, xml string) error {
	d, err := b.l.DomainLookupByName(domain)
	if err != nil {
		return err
	}
	_, err = b.l.DomainSnapshotCreateXML(d, xml, 0)
	return err
}

func (b *rpcBackend) revertSnapshot(domain, snapshot string) error {
	d, err := b.l.DomainLookupByName(domain)
	if err != nil {
		return err
	}
	s, err := b.l.DomainSnapshotLookupByName(d, snapshot, 0)
	if err != nil {
		return err
	}
	return b.l.DomainRevertToSnapshot(s, 0)
}

func (b *rpcBackend) networkExists(name string) (bool, error) {
	_, err := b.l.NetworkLookupByName(name)
	if isCode(err, libvirt.ErrNoNetwork) {
		return false, nil
	}
	return err == nil, err
}

func (b *rpcBackend) createNetwork(xml string) error {
	_, err := b.l.NetworkCreateXML(xml)
	return err
}

func (b *rpcBackend) screenshot(domain string) (string, []byte, error) {
	d, err := b.l.DomainLookupByName(domain)
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	mime, err := b.l.DomainScreenshot(d, &buf, 0, 0)
	// GUARD: go-libvirt decodes the reply's MIME type from the stream's final
	// (empty) message, so against a real libvirtd every call fails with
	// "xdr:DecodeUint: EOF" AFTER the image was streamed into buf. The image
	// is what matters (toPNG sniffs PNG/PPM itself); only an empty buf is a
	// failure. Treating the error as fatal recorded no screenshots at all
	// (found by internal/e2e/libvirt_test.go).
	if err != nil && buf.Len() == 0 {
		return "", nil, err
	}
	m := ""
	if len(mime) > 0 {
		m = mime[0]
	}
	return m, buf.Bytes(), nil
}

// defineFilter creates or replaces an nwfilter. libvirt refuses a redefinition
// that does not carry the existing filter's UUID ("already exists with uuid"),
// so an existing filter's UUID is put into the XML first.
func (b *rpcBackend) defineFilter(name, xml string) error {
	if f, err := b.l.NwfilterLookupByName(name); err == nil {
		u := f.UUID
		id := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
		i := strings.Index(xml, ">") + 1
		xml = xml[:i] + "<uuid>" + id + "</uuid>" + xml[i:]
	} else if !isCode(err, libvirt.ErrNoNwfilter) {
		return err
	}
	_, err := b.l.NwfilterDefineXML(xml)
	return err
}

func (b *rpcBackend) domainXML(name string) (string, error) {
	d, err := b.l.DomainLookupByName(name)
	if err != nil {
		return "", err
	}
	return b.l.DomainGetXMLDesc(d, 0)
}

func (b *rpcBackend) close() error { return b.l.Disconnect() }
