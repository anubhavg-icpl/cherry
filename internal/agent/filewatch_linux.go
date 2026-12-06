//go:build linux

// filewatch_linux.go: fanotify for filewatch.go. Needs CAP_SYS_ADMIN (mark
// a filesystem) and CAP_DAC_READ_SEARCH (open_by_handle_at): the agent is
// root under systemd. Any failure means "unavailable": the scanner alone.
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

type fanotifyWatch struct{}

// Watch reports each regular file closed after writing, on the filesystems
// of roots, as a path (the caller filters by root). Blocks until ctx ends.
func (fanotifyWatch) Watch(ctx context.Context, roots []FileRoot, fn func(path string)) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return fmt.Errorf("fanotify_init: %w", err)
	}
	defer unix.Close(fd)
	// One mark per filesystem, and an open directory on it to resolve the
	// handles the events carry (open_by_handle_at needs a mount fd).
	mounts := map[[8]byte]int{}
	defer func() {
		for _, m := range mounts {
			unix.Close(m)
		}
	}()
	for _, r := range roots {
		var st unix.Statfs_t
		if unix.Statfs(r.Dir, &st) != nil {
			continue // a root that does not exist (yet): the scanner covers it
		}
		var fsid [8]byte
		le := func(b []byte, v int32) { b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24) }
		le(fsid[0:], st.Fsid.Val[0])
		le(fsid[4:], st.Fsid.Val[1])
		if _, ok := mounts[fsid]; ok {
			continue
		}
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, unix.FAN_CLOSE_WRITE, unix.AT_FDCWD, r.Dir); err != nil {
			continue // e.g. a filesystem without file handles: scanner only there
		}
		m, err := unix.Open(r.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		mounts[fsid] = m
	}
	if len(mounts) == 0 {
		return errors.New("fanotify: no watched filesystem could be marked")
	}
	self := int32(os.Getpid())
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 500); n <= 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("fanotify read: %w", err)
		}
		for _, ev := range parseFanotify(buf[:n]) {
			m, ok := mounts[ev.FSID]
			if !ok || ev.PID == self {
				continue // the agent's own writes (the extracted sample) are not the sample's
			}
			dfd, err := unix.OpenByHandleAt(m, unix.NewFileHandle(ev.HandleType, ev.Handle), unix.O_PATH|unix.O_CLOEXEC)
			if err != nil {
				continue // the directory is gone already
			}
			dir, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(dfd))
			unix.Close(dfd)
			if err == nil {
				fn(filepath.Join(dir, ev.Name))
			}
		}
	}
	return nil
}
