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
// The race: an exec event carries only the PID, so argv and the path are
// read from /proc afterwards, and a child that lives under a millisecond
// can be gone by then (the kernel e2e caught 15-19 of 20 on 2-vCPU cloud
// VMs). readExec reads the fields in the order they vanish and, when
// nothing is left, still reports the PID with its parent from the FORK
// event (forkTable) and a Note: never silently dropped, but without argv.
// Alternatives that capture argv inside the kernel, at exec, weighed:
//   - audit (AUDIT_EXECVE over NETLINK_AUDIT): synchronous argv, no race,
//     no compiled objects. But it only emits records for a loaded
//     `-S execve` rule, so the agent would have to add a rule
//     (CAP_AUDIT_CONTROL) to the guest's system-wide audit config, fight
//     auditd for the single unicast reader (or need CAP_AUDIT_READ for the
//     read-only multicast group, kernel 3.16+), and audit on every exec
//     slows the whole guest.
//   - eBPF on tracepoint sched:sched_process_exec: argv and comm copied in
//     the kernel, no race, cheapest per event. But it needs BPF bytecode
//     shipped in the agent (a cilium/ebpf-style loader plus a compiled
//     object, or hand-written instructions), BTF/CO-RE for kernel
//     portability, CAP_BPF/CAP_SYS_ADMIN, and some distros lock down BPF.
//
// Neither is taken yet: with the fallback, the /proc race costs some argv,
// not the process. eBPF is the upgrade to make if argv of
// sub-millisecond children turns out to matter in practice; audit is not,
// because it rewrites guest-wide audit state other tools own.
//
// FORK and COMM records of the sample's own processes become reports too
// (fork-only children, renames): lineage.go, which says why and how bounded.
//
// This file is the OS-independent half: the wire parser, tested anywhere.
// The socket is execwatch_linux.go. Polling stays: it primes the baseline,
// and covers kernels without proc events or a dropped (ENOBUFS) burst.
package agent

import (
	"bytes"
	"encoding/binary"
)

// Wire constants from include/uapi/linux/connector.h and cn_proc.h.
const (
	cnIdxProc         = 1          // CN_IDX_PROC
	cnValProc         = 1          // CN_VAL_PROC
	procCnMcastListen = 1          // PROC_CN_MCAST_LISTEN
	procEventFork     = 0x00000001 // PROC_EVENT_FORK
	procEventExec     = 0x00000002 // PROC_EVENT_EXEC
	procEventComm     = 0x00000200 // PROC_EVENT_COMM
	nlmsgHdrLen       = 16         // struct nlmsghdr
	cnMsgLen          = 20         // struct cn_msg: id{idx,val} seq ack len flags
	procEventHdrLen   = 16         // struct proc_event: what cpu timestamp_ns
)

// cnEvent is one proc-connector record the agent uses: an exec of a
// process (thread-group leader), a fork that created a new process, or a
// process (leader) renaming itself (lineage.go).
type cnEvent struct {
	exec   bool   // false: a fork, unless rename
	rename bool   // PROC_EVENT_COMM
	pid    uint32 // the process (tgid) that exec'd or renamed, or the forked child
	parent uint32 // fork only: the parent's tgid
	comm   string // rename only: the new comm (at most 15 bytes)
}

// parseProcEvents returns the execs, process forks and renames in one datagram
// of netlink messages. The kernel writes host byte order; every Cherry guest
// is little-endian (x86-64, arm64). Layouts (cn_proc.h, after the 16-byte
// proc_event header): exec = process_pid, process_tgid; fork =
// parent_pid, parent_tgid, child_pid, child_tgid; comm = process_pid,
// process_tgid, char comm[16] (NUL-terminated). The kernel sends COMM on
// prctl(PR_SET_NAME) and on a write to /proc/<pid>/comm, not on exec.
func parseProcEvents(b []byte) []cnEvent {
	le := binary.LittleEndian
	var out []cnEvent
	for len(b) >= nlmsgHdrLen {
		n := int(le.Uint32(b[0:4]))
		if n < nlmsgHdrLen || n > len(b) {
			break
		}
		msg := b[nlmsgHdrLen:n]
		if len(msg) >= cnMsgLen+procEventHdrLen+8 &&
			le.Uint32(msg[0:4]) == cnIdxProc && le.Uint32(msg[4:8]) == cnValProc {
			ev := msg[cnMsgLen:]
			d := ev[procEventHdrLen:]
			switch le.Uint32(ev[0:4]) {
			case procEventExec:
				pid, tgid := le.Uint32(d[0:4]), le.Uint32(d[4:8])
				if pid == tgid { // a thread's exec replaces the whole group: report it once
					out = append(out, cnEvent{exec: true, pid: tgid})
				}
			case procEventFork:
				// A new thread is a fork record too (child_pid != child_tgid):
				// only new processes matter.
				if len(d) >= 16 {
					ptgid, cpid, ctgid := le.Uint32(d[4:8]), le.Uint32(d[8:12]), le.Uint32(d[12:16])
					if cpid == ctgid {
						out = append(out, cnEvent{pid: ctgid, parent: ptgid})
					}
				}
			case procEventComm:
				// A thread naming itself (Go, Java and Chrome name their
				// threads) is not the process's name: leaders only.
				if len(d) >= 24 && le.Uint32(d[0:4]) == le.Uint32(d[4:8]) {
					c := d[8:24]
					if i := bytes.IndexByte(c, 0); i >= 0 {
						c = c[:i]
					}
					out = append(out, cnEvent{rename: true, pid: le.Uint32(d[4:8]), comm: string(c)})
				}
			}
		}
		b = b[(n+3)&^3:] // NLMSG_ALIGN
	}
	return out
}

// parseExecs is parseProcEvents keeping only the exec'd PIDs.
func parseExecs(b []byte) []uint32 {
	var pids []uint32
	for _, e := range parseProcEvents(b) {
		if e.exec {
			pids = append(pids, e.pid)
		}
	}
	return pids
}

// forkTable remembers the parent of recently forked processes, for an exec
// whose /proc entry is already gone (the exec event itself carries no
// parent). GUARD: bounded (forkTableMax, oldest evicted first) because a
// fork loop is exactly what the sample may run; an evicted entry only
// costs that one record its parent.
type forkTable struct {
	parent map[uint32]uint32
	ring   []uint32 // insertion order, for eviction
	next   int
}

const forkTableMax = 8192

func (t *forkTable) put(child, parent uint32) {
	if t.parent == nil {
		t.parent, t.ring = make(map[uint32]uint32, forkTableMax), make([]uint32, 0, forkTableMax)
	}
	if _, ok := t.parent[child]; !ok {
		if len(t.ring) < forkTableMax {
			t.ring = append(t.ring, child)
		} else {
			delete(t.parent, t.ring[t.next])
			t.ring[t.next] = child
			t.next = (t.next + 1) % forkTableMax
		}
	}
	t.parent[child] = parent // a recycled PID: the newest fork wins
}

func (t *forkTable) get(child uint32) (uint32, bool) {
	p, ok := t.parent[child]
	return p, ok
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
