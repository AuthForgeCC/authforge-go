//go:build windows

package authforge

import (
	"os/exec"
	"syscall"
)

// hideCommandWindow keeps reg.exe from flashing a console window in GUI apps.
func hideCommandWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
