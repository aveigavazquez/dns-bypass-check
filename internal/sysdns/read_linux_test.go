package sysdns

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadResolvedOrigin(t *testing.T) {
	tool := func(dir, name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const resolvectl = `echo "Link 2 (eth0): 8.8.8.8"`
	// Stands in for nmcli: the connection name, or one of its settings.
	const managed = `case "$*" in *GENERAL.CONNECTION*) echo lan;; *ignore-auto-dns*) echo no;; esac`

	for _, tt := range []struct {
		name, nmcli string
		unsure      bool
	}{
		{"no NetworkManager", "", true},
		{"NetworkManager doesn't manage the interface", "echo", true},
		{"NetworkManager manages it", managed, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tool(dir, "resolvectl", resolvectl)
			if tt.nmcli != "" {
				tool(dir, "nmcli", tt.nmcli)
			}
			t.Setenv("PATH", dir)
			cfg, err := Read(context.Background(), "eth0")
			if err != nil || len(cfg.Servers) != 1 {
				t.Fatalf("Read = %+v, %v", cfg, err)
			}
			if cfg.Unsure != tt.unsure {
				t.Errorf("Unsure = %v, want %v", cfg.Unsure, tt.unsure)
			}
		})
	}
}
