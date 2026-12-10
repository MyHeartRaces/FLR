//go:build linux

package native

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// HardenChild puts a router engine in its own process group and stops it if
// the controller exits.
func HardenChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
}

// LoopbackListenerInode requires a unique IPv4 LISTEN entry on 127.0.0.1
// and an open descriptor for that socket in the expected process.
func LoopbackListenerInode(pid, port int) (string, error) {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return "", err
	}
	defer f.Close()
	addr := fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}), port)
	var inode string
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 10 || fields[1] != addr || fields[3] != "0A" {
			continue
		}
		if inode != "" || fields[9] == "0" {
			return "", errors.New("loopback listener inode is ambiguous")
		}
		inode = fields[9]
	}
	if err := lines.Err(); err != nil {
		return "", err
	}
	if inode == "" {
		return "", errors.New("loopback listener not found")
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	socket := "socket:[" + inode + "]"
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err == nil && target == socket {
			return inode, nil
		}
	}
	return "", errors.New("process does not own the loopback listener")
}
