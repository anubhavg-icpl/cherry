// conns.go: converts gopsutil TCP rows into the agent's Conn, for both guest
// families (gopsutil reads GetExtendedTcpTable on Windows, /proc/net/tcp* plus
// the fd -> inode map on Linux). Free of build tags so the conversion (state
// names, address parsing) is unit-tested everywhere.
package agent

import (
	"net/netip"

	gnet "github.com/shirou/gopsutil/v4/net"
)

// psStates maps gopsutil's state names to the names PowerShell's
// Get-NetTCPConnection used, which the host stores and shows verbatim; Linux
// guests use the same names so the UI reads the same for both.
var psStates = map[string]string{
	"CLOSED": "Closed", "LISTEN": "Listen", "SYN_SENT": "SynSent", "SYN_RECEIVED": "SynReceived",
	"ESTABLISHED": "Established", "FIN_WAIT_1": "FinWait1", "FIN_WAIT_2": "FinWait2",
	"CLOSE_WAIT": "CloseWait", "CLOSING": "Closing", "LAST_ACK": "LastAck",
	"TIME_WAIT": "TimeWait", "DELETE": "DeleteTCB",
	// Linux spellings (gopsutil net_linux.go tcpStatuses) of the same states.
	"SYN_RECV": "SynReceived", "FIN_WAIT1": "FinWait1", "FIN_WAIT2": "FinWait2", "CLOSE": "Closed",
}

// fromGopsutil drops rows whose addresses do not parse rather than failing
// the whole tick: a partial table beats no table.
func fromGopsutil(cs []gnet.ConnectionStat) []Conn {
	out := make([]Conn, 0, len(cs))
	for _, c := range cs {
		la, err1 := netip.ParseAddr(c.Laddr.IP)
		ra, err2 := netip.ParseAddr(c.Raddr.IP)
		if err1 != nil || err2 != nil || c.Pid < 0 {
			continue
		}
		st, ok := psStates[c.Status]
		if !ok {
			st = "Bound" // PowerShell's catch-all (MIB state 100)
		}
		out = append(out, Conn{
			LocalAddr: la.Unmap(), LocalPort: uint16(c.Laddr.Port),
			RemoteAddr: ra.Unmap(), RemotePort: uint16(c.Raddr.Port),
			State: st, PID: uint32(c.Pid),
		})
	}
	return out
}

// gopsutilNet is the live TCP table on both guest families.
type gopsutilNet struct{}

func (gopsutilNet) Conns() ([]Conn, error) {
	cs, err := gnet.Connections("tcp") // "tcp" = tcp4 + tcp6
	if err != nil {
		return nil, err
	}
	return fromGopsutil(cs), nil
}
