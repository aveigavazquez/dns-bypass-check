// Package neterr recognises socket errors on every operating system. On
// Windows they are the WSAE* ones, which errors.Is doesn't match with the
// syscall.E* names.
package neterr

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

var wsa = map[syscall.Errno]syscall.Errno{
	syscall.EADDRINUSE:    windows.WSAEADDRINUSE,
	syscall.EADDRNOTAVAIL: windows.WSAEADDRNOTAVAIL,
	syscall.EAFNOSUPPORT:  windows.WSAEAFNOSUPPORT,
	syscall.ECONNREFUSED:  windows.WSAECONNREFUSED,
	syscall.ECONNRESET:    windows.WSAECONNRESET,
	syscall.EHOSTUNREACH:  windows.WSAEHOSTUNREACH,
	syscall.ENETUNREACH:   windows.WSAENETUNREACH,
}

// Is reports whether err is the socket error target, e.g. syscall.ENETUNREACH.
func Is(err error, target syscall.Errno) bool {
	if errors.Is(err, target) {
		return true
	}
	w, ok := wsa[target]
	return ok && errors.Is(err, w)
}
