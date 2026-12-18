package apicheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// fakePihole mimics the parts of the Pi-hole v6 API the check uses.
type fakePihole struct {
	mu        sync.Mutex
	password  string
	logged    []string // domains in the query log
	loggedOut bool
	privacy   int // misc.privacylevel
}

func (f *fakePihole) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var in struct{ Password string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Password != f.password {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"session":{"valid":false,"sid":null,"message":"password incorrect"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"s3cr3t"}}`))
		case http.MethodDelete:
			f.mu.Lock()
			f.loggedOut = r.Header.Get("X-FTL-SID") == "s3cr3t"
			f.mu.Unlock()
			w.WriteHeader(http.StatusGone)
		}
	})
	mux.HandleFunc("/api/config/misc/privacylevel", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"config":{"misc":{"privacylevel":%d}}}`, f.privacy)
	})
	mux.HandleFunc("/api/queries", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-FTL-SID") != "s3cr3t" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		domain := r.URL.Query().Get("domain")
		var qs []map[string]any
		f.mu.Lock()
		for _, d := range f.logged {
			if d == domain {
				qs = append(qs, map[string]any{"domain": d, "client": map[string]string{"ip": "192.168.1.50", "name": "laptop"}})
			}
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"queries": qs})
	})
	return mux
}

func TestRun(t *testing.T) {
	tests := []struct {
		name     string
		password string
		reaches  bool // the lookup reaches Pi-hole
		want     report.Status
		detail   string
	}{
		{"query reaches Pi-hole", "app-pw", true, report.OK, "192.168.1.50 (laptop)"},
		{"query goes elsewhere", "app-pw", false, report.Open, "is not in Pi-hole's query log"},
		{"wrong password", "nope", true, report.Skipped, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakePihole{password: "app-pw"}
			srv := httptest.NewServer(f.handler(t))
			defer srv.Close()
			lookup := func(_ context.Context, name string) error {
				if tt.reaches {
					f.mu.Lock()
					// A and AAAA: two log entries for one lookup.
					f.logged = append(f.logged, strings.TrimSuffix(name, "."), strings.TrimSuffix(name, "."))
					f.mu.Unlock()
				}
				return nil
			}
			got := Run(context.Background(), Config{URL: srv.URL + "/api", Password: tt.password, Timeout: 2 * time.Second}, lookup)
			if got.Status != tt.want {
				t.Fatalf("status = %s, want %s (%+v)", got.Status, tt.want, got)
			}
			if tt.want == report.OK && strings.Count(strings.Join(got.Details, "\n"), tt.detail) != 1 {
				t.Errorf("client listed more than once: %q", got.Details)
			}
			if tt.detail != "" && !strings.Contains(strings.Join(got.Details, "\n"), tt.detail) {
				t.Errorf("details %q do not mention %q", got.Details, tt.detail)
			}
			if tt.want != report.Skipped && !f.loggedOut {
				t.Errorf("session was not closed")
			}
		})
	}

	// With a privacy level the log never shows the name: not a bypass.
	hidden := &fakePihole{privacy: 1}
	hiddenSrv := httptest.NewServer(hidden.handler(t))
	defer hiddenSrv.Close()
	got := Run(context.Background(), Config{URL: hiddenSrv.URL + "/api", Timeout: time.Second}, nil)
	if got.Status != report.Skipped || !strings.Contains(got.Summary, "misc.privacylevel is 1") {
		t.Errorf("hidden domains: got %+v", got)
	}

	// With a second Pi-hole, one log without the query proves nothing.
	first := &fakePihole{}
	firstSrv := httptest.NewServer(first.handler(t))
	defer firstSrv.Close()
	got = Run(context.Background(), Config{URL: firstSrv.URL + "/api", Timeout: time.Second, SeveralPiholes: true}, func(context.Context, string) error { return nil })
	if got.Status != report.Warn || !strings.Contains(got.Summary, "another Pi-hole") {
		t.Errorf("two Pi-holes: got %+v", got)
	}

	// Nothing listens on this port: the result explains what to look at.
	got = Run(context.Background(), Config{URL: "http://127.0.0.1:1/api", Timeout: time.Second}, nil)
	if got.Status != report.Skipped || len(got.Details) == 0 || !strings.Contains(got.Details[0], "firewall") {
		t.Errorf("unreachable API: got %+v", got)
	}

	// Pi-hole v5 has no /api: the result says v6 is needed.
	v5 := httptest.NewServer(http.NotFoundHandler())
	defer v5.Close()
	got = Run(context.Background(), Config{URL: v5.URL + "/api", Timeout: time.Second}, nil)
	if got.Status != report.Skipped || !strings.Contains(got.Summary, "Pi-hole v6") {
		t.Errorf("Pi-hole v5: got %+v", got)
	}

	got = Run(context.Background(), Config{}, nil)
	if got.Status != report.Skipped {
		t.Errorf("no -api: status %s, want SKIPPED", got.Status)
	}
}

func TestPlainHTTPWarning(t *testing.T) {
	for _, tt := range []struct {
		url  string
		warn bool
	}{
		{"http://pi.hole/api", true},
		{"http://192.168.1.2/api", true},
		{"http://[fd00::2]/api", true},
		{"http://127.0.0.1:8080/api", false},
		{"http://127.1.2.3/api", false},
		{"http://[::1]/api", false},
		{"http://localhost/api", false},
		{"https://pi.hole/api", false},
		{"", false},
	} {
		got := PlainHTTPWarning(tt.url)
		if (got != "") != tt.warn {
			t.Errorf("PlainHTTPWarning(%q) = %q, want warning=%v", tt.url, got, tt.warn)
		}
		if tt.warn && !strings.Contains(got, "clear text") {
			t.Errorf("PlainHTTPWarning(%q) = %q, want it to mention clear text", tt.url, got)
		}
	}
}
