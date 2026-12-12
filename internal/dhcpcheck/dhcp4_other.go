//go:build !linux

package dhcpcheck

import (
	"context"
	"net"
	"time"
)

// Discover4 needs a raw packet socket to send from an unconfigured address,
// which only Linux offers.
func Discover4(context.Context, *net.Interface, time.Duration) ([]Offer, error) {
	return nil, ErrUnsupported
}
