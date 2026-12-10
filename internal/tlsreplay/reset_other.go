//go:build !windows

package tlsreplay

import (
	"errors"
	"syscall"
)

// connectionDropped reports whether err is the peer abandoning the connection
// rather than closing it in order.
func connectionDropped(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE)
}
