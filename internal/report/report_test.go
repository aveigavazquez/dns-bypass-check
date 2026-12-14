package report

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestExplainUnusable(t *testing.T) {
	got := ExplainUnusable([]netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2001:db8::53"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("0.0.0.0"),
	})
	if len(got) != 2 {
		t.Fatalf("got %d lines %q, want 2 (loopback and unspecified only)", len(got), got)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "::1 is every device's own loopback address") {
		t.Errorf("missing loopback explanation in %q", joined)
	}
	if !strings.Contains(joined, "0.0.0.0 is the unspecified address, not a usable DNS server") {
		t.Errorf("missing unspecified explanation in %q", joined)
	}
}

func TestWriteJSONIncludesHeader(t *testing.T) {
	var buf bytes.Buffer
	doc := Document{
		Version:   "0.1.0",
		Interface: "eth0",
		Pihole:    []string{"192.168.1.2", "fd00::2"},
		Results: []Result{
			{ID: 0, Name: "Pi-hole answers", Status: OK, Summary: "fine"},
		},
	}
	if err := WriteJSON(&buf, doc); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version   string   `json:"version"`
		Interface string   `json:"interface"`
		Pihole    []string `json:"pihole"`
		Results   []struct {
			ID     int    `json:"id"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not a JSON object: %v\n%s", err, buf.String())
	}
	if got.Version != "0.1.0" || got.Interface != "eth0" {
		t.Errorf("header = %q/%q, want 0.1.0/eth0", got.Version, got.Interface)
	}
	if len(got.Pihole) != 2 || got.Pihole[0] != "192.168.1.2" || got.Pihole[1] != "fd00::2" {
		t.Errorf("pihole = %v", got.Pihole)
	}
	if len(got.Results) != 1 || got.Results[0].Status != "OK" {
		t.Errorf("results = %+v", got.Results)
	}
}

func TestWriteJSONEmptySlicesAreArraysNotNull(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, Document{Version: "dev", Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["pihole"]) != "[]" || string(got["results"]) != "[]" {
		t.Errorf("pihole/results = %s/%s, want []/[]", got["pihole"], got["results"])
	}
}
