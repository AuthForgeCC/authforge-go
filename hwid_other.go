//go:build !windows

package authforge

import "os/exec"

func hideCommandWindow(cmd *exec.Cmd) {}
