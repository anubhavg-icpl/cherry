// Contract: the thin netlink layer. Turns Ruleset() into one atomic nftables
// transaction, and owns the /proc/sys forwarding switches. Needs
// CAP_NET_ADMIN; the pure rule construction lives in rules.go.
//
// Atomic replace: nftables has no "replace table", so a single batch does
// add -> delete -> add -> chains/rules. The first add makes the delete safe
// when the table is absent (ENOENT would abort the batch); the delete drops
// any previous contents; the kernel applies the whole batch or none of it, so
// there is never a window with the cherry rules missing or doubled.
package firewall

import (
	"errors"
	"fmt"
	"os"

	"github.com/google/nftables"
)

const (
	ipv4Forward = "/proc/sys/net/ipv4/ip_forward"
	ipv6Forward = "/proc/sys/net/ipv6/conf/all/forwarding"
)

// Apply (re)creates table "inet cherry" with the cherry rule set. Idempotent.
func Apply(c Config) error { return applyOn(nil, c) }

// Remove deletes table "inet cherry"; absent is not an error.
func Remove() error { return removeOn(nil) }

// EnableForwarding turns on IPv4/IPv6 forwarding until reboot. Persist it
// yourself (sysctl.d) if wanted: the old script's /etc edits are gone on purpose.
func EnableForwarding() error {
	if err := os.WriteFile(ipv4Forward, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enable ipv4 forwarding: %w", err)
	}
	// IPv6 may be compiled out or disabled; the guest net is IPv4 only.
	if err := os.WriteFile(ipv6Forward, []byte("1\n"), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("enable ipv6 forwarding: %w", err)
	}
	return nil
}

// conn is nil for the host netns; tests pass a Conn bound to a private one.
func connOr(conn *nftables.Conn) (*nftables.Conn, error) {
	if conn != nil {
		return conn, nil
	}
	return nftables.New()
}

func applyOn(conn *nftables.Conn, c Config) error {
	chains, err := Ruleset(c)
	if err != nil {
		return err
	}
	if conn, err = connOr(conn); err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	conn.AddTable(t)
	conn.DelTable(t)
	conn.AddTable(t)
	for _, ch := range chains {
		nc := conn.AddChain(&nftables.Chain{
			Name: ch.Name, Table: t, Type: ch.Type, Hooknum: ch.Hook, Priority: ch.Priority,
		})
		for _, r := range ch.Rules {
			conn.AddRule(&nftables.Rule{Table: t, Chain: nc, Exprs: r.Exprs})
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("apply nftables table inet %s (needs root/CAP_NET_ADMIN): %w", TableName, err)
	}
	return nil
}

func removeOn(conn *nftables.Conn) error {
	conn, err := connOr(conn)
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	conn.AddTable(t) // makes the delete succeed when the table is absent
	conn.DelTable(t)
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("remove nftables table inet %s (needs root/CAP_NET_ADMIN): %w", TableName, err)
	}
	return nil
}
