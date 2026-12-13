//go:build windows

package server

import (
	"errors"
	"syscall"
)

func isConnectionReset(err error) bool {
	// Windows can report either error when a TCP peer resets the socket.
	return errors.Is(err, syscall.WSAECONNRESET) || errors.Is(err, syscall.ERROR_NETNAME_DELETED)
}
