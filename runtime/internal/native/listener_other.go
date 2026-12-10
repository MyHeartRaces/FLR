//go:build !linux

package native

import (
	"errors"
	"os/exec"
)

func HardenChild(_ *exec.Cmd) {}

func LoopbackListenerInode(_, _ int) (string, error) {
	return "", errors.New("loopback listener ownership requires Linux procfs")
}
