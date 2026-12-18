//go:build !windows

package neterr

import (
	"errors"
	"syscall"
)

// Is reports whether err is the socket error target, e.g. syscall.ENETUNREACH.
func Is(err error, target syscall.Errno) bool { return errors.Is(err, target) }
