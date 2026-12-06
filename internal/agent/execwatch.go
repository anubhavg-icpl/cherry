// execwatch.go: process starts pushed by the kernel, not polled (#36).
//
// The poller (agent.go, SniffEvery = 2 s) diffs the process table, so a
// process that starts and exits between two polls is never seen: exactly a
// dropper's `curl | sh` stage. On Linux the agent (root) also subscribes to
// the kernel's process connector (Documentation/driver-api/connector.rst,
// include/uapi/linux/cn_proc.h), which sends an event at every exec; the
// agent then reads that one process from /proc at once, while it still
// exists. Chosen over eBPF: no BPF objects to compile and ship, no
// third-party library, works on any kernel with CONFIG_PROC_EVENTS.
//
// This file is the OS-independent half: the wire parser, tested anywhere.
// The socket is execwatch_linux.go. Polling stays: it primes the baseline,
// and covers kernels without proc events or a dropped (ENOBUFS) burst.
package agent

import "encoding/binary"

// Wire constants from include/uapi/linux/connector.h and cn_proc.h.
const (
	cnIdxProc         = 1          // CN_IDX_PROC
	cnValProc         = 1          // CN_VAL_PROC
	procCnMcastListen = 1          // PROC_CN_MCAST_LISTEN
	procEventExec     = 0x00000002 // PROC_EVENT_EXEC
	nlmsgHdrLen       = 16         // struct nlmsghdr
	cnMsgLen          = 20         // struct cn_msg: id{idx,val} seq ack len flags
	procEventHdrLen   = 16         // struct proc_event: what cpu timestamp_ns
)

// parseExecs returns the PIDs of processes (thread-group leaders) that
// exec'd, from one datagram of netlink messages. The kernel writes host
// byte order; every Cherry guest is little-endian (x86-64, arm64).
func parseExecs(b []byte) []uint32 {
	le := binary.LittleEndian
	var pids []uint32
	for len(b) >= nlmsgHdrLen {
		n := int(le.Uint32(b[0:4]))
		if n < nlmsgHdrLen || n > len(b) {
			break
		}
		msg := b[nlmsgHdrLen:n]
		if len(msg) >= cnMsgLen+procEventHdrLen+8 &&
			le.Uint32(msg[0:4]) == cnIdxProc && le.Uint32(msg[4:8]) == cnValProc {
			ev := msg[cnMsgLen:]
			if le.Uint32(ev[0:4]) == procEventExec {
				pid, tgid := le.Uint32(ev[16:20]), le.Uint32(ev[20:24])
				if pid == tgid { // a thread's exec replaces the whole group: report it once
					pids = append(pids, tgid)
				}
			}
		}
		b = b[(n+3)&^3:] // NLMSG_ALIGN
	}
	return pids
}

// listenMsg is the subscription datagram: nlmsghdr + cn_msg + op.
func listenMsg(pid uint32) []byte {
	le := binary.LittleEndian
	b := make([]byte, nlmsgHdrLen+cnMsgLen+4)
	le.PutUint32(b[0:], uint32(len(b)))
	le.PutUint16(b[4:], 3) // NLMSG_DONE: the connector's request type
	le.PutUint32(b[12:], pid)
	m := b[nlmsgHdrLen:]
	le.PutUint32(m[0:], cnIdxProc)
	le.PutUint32(m[4:], cnValProc)
	le.PutUint16(m[16:], 4) // payload length
	le.PutUint32(m[cnMsgLen:], procCnMcastListen)
	return b
}
