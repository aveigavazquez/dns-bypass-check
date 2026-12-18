// Package report holds the result of a check and renders a set of results
// as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Status is the outcome of a single check.
type Status int

const (
	// OK means the check found no way around Pi-hole.
	OK Status = iota
	// Open means the check found a way for devices to bypass Pi-hole.
	Open
	// Warn means something looks off but is not a bypass by itself.
	Warn
	// Skipped means the check could not run (missing privileges, no IPv6, ...).
	Skipped
)

func (s Status) String() string {
	switch s {
	case OK:
		return "OK"
	case Open:
		return "OPEN"
	case Warn:
		return "WARN"
	case Skipped:
		return "SKIPPED"
	}
	return fmt.Sprintf("Status(%d)", int(s))
}

// MarshalJSON renders the status as its name.
func (s Status) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// Result is what one check found.
type Result struct {
	ID      int      `json:"id"`
	Name    string   `json:"name"`
	Status  Status   `json:"status"`
	Summary string   `json:"summary"`
	Details []string `json:"details,omitempty"`
	Fix     string   `json:"fix,omitempty"`
	// Source says where the finding comes from: SourceProbe for what the
	// check measured on the network, SourceSystem for this computer's own
	// DNS settings, read when the probe couldn't run. Empty when skipped.
	Source string `json:"source,omitempty"`
}

// Values of Result.Source.
const (
	SourceProbe  = "probe"
	SourceSystem = "system"
)

// NotPihole ends a detail line that lists n DNS servers.
func NotPihole(n int) string {
	if n == 1 {
		return "which is not Pi-hole"
	}
	return "which are not Pi-hole"
}

// ExplainUnusable returns a detail line for each address in addrs that can
// never work as a DNS server handed to other devices: a loopback address
// (every device would ask itself), the unspecified address, or a multicast
// address. Ordinary foreign resolvers get no line; "which is not Pi-hole"
// already says what is wrong with those.
func ExplainUnusable(addrs []netip.Addr) []string {
	var details []string
	for _, a := range addrs {
		a = a.WithZone("")
		switch {
		case a.IsLoopback() && a.Is6():
			details = append(details, fmt.Sprintf("%s is every device's own loopback address, so each device would ask itself and never reach Pi-hole; use Pi-hole's own IPv6 address instead, ideally its ULA (fd00::/8), which doesn't change with the ISP prefix", a))
		case a.IsLoopback():
			details = append(details, fmt.Sprintf("%s is every device's own loopback address, so each device would ask itself and never reach Pi-hole; hand out Pi-hole's own address instead", a))
		case a.IsUnspecified():
			details = append(details, fmt.Sprintf("%s is the unspecified address, not a usable DNS server", a))
		case a.IsMulticast():
			details = append(details, fmt.Sprintf("%s is a multicast address, not a usable DNS server", a))
		}
	}
	return details
}

// AnyOpen reports whether at least one result found a bypass.
func AnyOpen(results []Result) bool {
	for _, r := range results {
		if r.Status == Open {
			return true
		}
	}
	return false
}

// WriteText renders the results for a human reader. Checks 1 to 6 and
// checks 7 and 8 get a heading each, so the output itself says what they
// prove: checks 1 to 6 show what the network allows, 7 and 8 what reached
// Pi-hole. Notes are printed once, after the summary line: they explain
// something that applies to several results (for example how to grant
// the privileges the skipped checks need) without repeating it under
// each one.
func WriteText(w io.Writer, results []Result, notes ...string) error {
	counts := map[Status]int{}
	var b strings.Builder
	allows, reached := false, false
	for _, r := range results {
		counts[r.Status]++
		switch {
		case r.ID >= 1 && r.ID <= 6 && !allows:
			b.WriteString("What your network allows\n\n")
			allows = true
		case r.ID == 7 && !reached:
			b.WriteString("What reached Pi-hole\n\n")
			reached = true
		}
		fmt.Fprintf(&b, "%-9s %d  %s\n", "["+r.Status.String()+"]", r.ID, r.Name)
		fmt.Fprintf(&b, "%12s%s\n", "", r.Summary)
		for _, d := range r.Details {
			fmt.Fprintf(&b, "%12s- %s\n", "", d)
		}
		if r.Fix != "" {
			fmt.Fprintf(&b, "%12sFix: %s\n", "", r.Fix)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Summary: %d open, %d warning, %d OK, %d skipped.\n",
		counts[Open], counts[Warn], counts[OK], counts[Skipped])
	for _, n := range notes {
		if n != "" {
			b.WriteString("\n" + n + "\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Document is a full report: the header the text output prints (tool
// version, interface, Pi-hole addresses) plus the check results, so a saved
// JSON report says what was checked and with which version.
type Document struct {
	Version   string   `json:"version"`
	Interface string   `json:"interface"`
	Pihole    []string `json:"pihole"`
	Results   []Result `json:"results"`
	// Notes carries the same once-only explanations the text output
	// prints after the summary, so scripts can show them too.
	Notes []string `json:"notes,omitempty"`
}

// WriteJSON renders the document as indented JSON.
func WriteJSON(w io.Writer, doc Document) error {
	if doc.Pihole == nil {
		doc.Pihole = []string{}
	}
	if doc.Results == nil {
		doc.Results = []Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
