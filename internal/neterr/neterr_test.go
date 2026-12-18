package neterr

import (
	"net"
	"syscall"
	"testing"
)

func TestIsPortInUse(t *testing.T) {
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, err = net.ListenUDP("udp4", a.LocalAddr().(*net.UDPAddr))
	if !Is(err, syscall.EADDRINUSE) {
		t.Errorf("Is(%v, EADDRINUSE) = false", err)
	}
	if Is(err, syscall.ENETUNREACH) {
		t.Errorf("Is(%v, ENETUNREACH) = true", err)
	}
}
