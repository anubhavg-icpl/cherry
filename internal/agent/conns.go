// conns.go: converts gopsutil TCP rows into the agent's Conn. Kept free of
// build tags so the conversion (state names, address parsing) is unit-tested
// on Linux even though the live call only runs on Windows.
package agent

import (
	"net/netip"

	gnet "github.com/shirou/gopsutil/v4/net"
)

// psStates maps gopsutil's MIB_TCP_STATE names to the names PowerShell's
// Get-NetTCPConnection used, which the host stores and shows verbatim.
var psStates = map[string]string{
	"CLOSED": "Closed", "LISTEN": "Listen", "SYN_SENT": "SynSent", "SYN_RECEIVED": "SynReceived",
	"ESTABLISHED": "Established", "FIN_WAIT_1": "FinWait1", "FIN_WAIT_2": "FinWait2",
	"CLOSE_WAIT": "CloseWait", "CLOSING": "Closing", "LAST_ACK": "LastAck",
	"TIME_WAIT": "TimeWait", "DELETE": "DeleteTCB",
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
