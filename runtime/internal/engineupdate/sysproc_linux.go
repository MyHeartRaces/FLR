//go:build linux

package engineupdate

import (
	"os/exec"

	"github.com/MyHeartRaces/FLR/runtime/internal/native"
)

func hardenChild(cmd *exec.Cmd) {
	native.HardenChild(cmd)
}

// listenerInode requires a unique IPv4 LISTEN entry at the canary address and
// an open descriptor for that socket in the child itself.
func listenerInode(pid, port int) (string, error) {
	return native.LoopbackListenerInode(pid, port)
}
