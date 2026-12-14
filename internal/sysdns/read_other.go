//go:build !linux && !darwin && !windows

package sysdns

import "context"

// Read has no source of DNS settings on this system.
func Read(context.Context, string) (Config, error) {
	return Config{}, ErrNotFound
}
