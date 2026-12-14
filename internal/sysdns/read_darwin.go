package sysdns

import (
	"context"
	"os/exec"
	"time"
)

// Read returns the DNS servers macOS uses on iface, from `scutil --dns`.
// macOS doesn't say there whether a server was set by hand.
func Read(ctx context.Context, iface string) (Config, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "scutil", "--dns").Output()
	if err != nil {
		return Config{}, ErrNotFound
	}
	return Config{Servers: ParseScutil(string(out), iface), Source: "scutil --dns"}, nil
}
