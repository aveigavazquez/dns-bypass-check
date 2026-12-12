// Package report holds the result of a check and renders a set of results
// as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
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

// WriteText renders the results for a human reader.
func WriteText(w io.Writer, results []Result) error {
	counts := map[Status]int{}
	var b strings.Builder
	for _, r := range results {
		counts[r.Status]++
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
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON renders the results as an indented JSON array.
func WriteJSON(w io.Writer, results []Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}
