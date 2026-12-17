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

func TestWriteTextPrintsNotesOnceAfterSummary(t *testing.T) {
	var buf bytes.Buffer
	results := []Result{
		{ID: 1, Name: "one", Status: Skipped, Summary: "Needs raw network access, see the note below."},
		{ID: 2, Name: "two", Status: Skipped, Summary: "Needs raw network access, see the note below."},
	}
	note := "2 checks were skipped because they need raw network access.\n  sudo setcap cap_net_raw,cap_net_bind_service+ep /usr/local/bin/dns-bypass-check"
	if err := WriteText(&buf, results, note); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Count(out, "setcap") != 1 {
		t.Errorf("setcap printed %d times, want once:\n%s", strings.Count(out, "setcap"), out)
	}
	if strings.Index(out, "Summary:") > strings.Index(out, "2 checks were skipped") {
		t.Errorf("note is not after the summary line:\n%s", out)
	}
}

func TestWriteTextGroupsAllowsAndReached(t *testing.T) {
	var buf bytes.Buffer
	results := []Result{
		{ID: 0, Name: "zero", Status: OK, Summary: "fine"},
		{ID: 1, Name: "one", Status: Open, Summary: "open"},
		{ID: 6, Name: "six", Status: OK, Summary: "fine"},
		{ID: 7, Name: "seven", Status: Skipped, Summary: "skipped"},
	}
	if err := WriteText(&buf, results); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, heading := range []string{"What your network allows\n", "What reached Pi-hole\n"} {
		if strings.Count(out, heading) != 1 {
			t.Errorf("heading %q printed %d times, want once:\n%s", heading, strings.Count(out, heading), out)
		}
	}
	// Check 0 stands alone, checks 1 to 6 sit under the first heading
	// and check 7 under the second.
	order := []string{"0  zero", "What your network allows", "1  one", "6  six", "What reached Pi-hole", "7  seven"}
	for i := 1; i < len(order); i++ {
		if strings.Index(out, order[i-1]) > strings.Index(out, order[i]) {
			t.Errorf("%q comes after %q:\n%s", order[i-1], order[i], out)
		}
	}
}

func TestWriteJSONIncludesNotes(t *testing.T) {
	var buf bytes.Buffer
	doc := Document{Version: "dev", Interface: "eth0", Notes: []string{"grant once: sudo setcap ..."}}
	if err := WriteJSON(&buf, doc); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "setcap") {
		t.Errorf("notes = %v", got.Notes)
	}
	// No notes: the field stays out, so existing consumers see no change.
	buf.Reset()
	if err := WriteJSON(&buf, Document{Version: "dev", Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "notes") {
		t.Errorf("empty notes still rendered:\n%s", buf.String())
	}
}
