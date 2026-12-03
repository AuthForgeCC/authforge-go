//go:build !windows

package authforge

import "errors"

func readWindowsMachineGUID() (string, error) {
	return "", errors.New("not Windows")
}
