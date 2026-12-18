package apicheck

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

func TestEvaluateSilent(t *testing.T) {
	now := time.Unix(1800000000, 0)
	pihole := []netip.Addr{netip.MustParseAddr("192.168.1.2")}
	dev := func(ip, name, iface string, seen, query time.Duration) device {
		d := device{Interface: iface, LastQuery: now.Add(-query).Unix()}
		b, _ := json.Marshal([]map[string]any{{"ip": ip, "name": name, "lastSeen": now.Add(-seen).Unix()}})
		if err := json.Unmarshal(b, &d.IPs); err != nil {
			t.Fatal(err)
		}
		return d
	}
	active := dev("192.168.1.50", "laptop", "eth0", time.Minute, time.Minute)
	tv := dev("192.168.1.60", "tv", "eth0", time.Minute, 48*time.Hour)
	ignored := []device{
		dev("192.168.1.70", "left", "eth0", 5*time.Hour, 48*time.Hour),
		dev("192.168.1.2", "pi.hole", "eth0", time.Minute, 48*time.Hour),
		dev("172.17.0.5", "container", "docker0", time.Minute, 48*time.Hour),
		dev("172.18.0.5", "container", "br-0123456789ab", time.Minute, 48*time.Hour),
		{Interface: "eth0"},
	}

	for _, tt := range []struct {
		name    string
		devices []device
		want    report.Status
		details int
	}{
		{"one went silent", append([]device{active, tv}, ignored...), report.Warn, 1},
		{"all active", append([]device{active}, ignored...), report.OK, 0},
		{"nothing to look at", ignored, report.Skipped, 0},
	} {
		got := evaluateSilent(report.Result{ID: 8}, tt.devices, now, 6*time.Hour, pihole, false)
		if got.Status != tt.want || len(got.Details) != tt.details {
			t.Errorf("%s: got %+v, want %s with %d devices", tt.name, got, tt.want, tt.details)
		}
		if tt.details == 1 && !strings.HasPrefix(got.Details[0], "192.168.1.60 (tv): last query on ") {
			t.Errorf("%s: detail %q", tt.name, got.Details[0])
		}
	}
}

func TestShort(t *testing.T) {
	for d, want := range map[time.Duration]string{6 * time.Hour: "6h", 90 * time.Minute: "1h30m", 10 * time.Minute: "10m", 30 * time.Second: "30s"} {
		if got := short(d); got != want {
			t.Errorf("short(%v) = %q, want %q", d, got, want)
		}
	}
}
