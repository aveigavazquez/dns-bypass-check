package apicheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseWeb(t *testing.T) {
	var qs []logEntry
	add := func(domain, ip, name string) {
		e := logEntry{Time: 1797279142.5, Domain: domain}
		e.Client.IP, e.Client.Name = ip, name
		qs = append(qs, e)
	}
	// Newest first, as the API lists them.
	add("dns-bypass-check-web-bbbb2222.test", "192.168.1.60", "192.168.1.60")
	add("other-name.test", "192.168.1.50", "")
	add("dns-bypass-check-web-NOTHEX.test", "192.168.1.50", "")
	add("dns-bypass-check-web-aaaa1111.test", "192.168.1.50", "phone")

	got := parseWeb(qs)
	want := []Sighting{
		{Time: time.Unix(0, 1797279142500000000), ID: "aaaa1111", Client: "192.168.1.50", Name: "phone"},
		{Time: time.Unix(0, 1797279142500000000), ID: "bbbb2222", Client: "192.168.1.60"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseWeb = %+v\nwant %+v", got, want)
	}
}

func TestWatch(t *testing.T) {
	var (
		mu      sync.Mutex
		logins  int
		polls   int
		domains []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			logins++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"s3cr3t"}}`))
		}
	})
	mux.HandleFunc("/api/config/misc/privacylevel", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"config":{"misc":{"privacylevel":0}}}`))
	})
	mux.HandleFunc("/api/queries", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		polls++
		domains = append(domains, r.URL.Query().Get("domain"))
		if polls == 2 {
			// The session timed out once.
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// The same phone sends A and AAAA, and shows up again on later polls.
		q := func(id, ip string) map[string]any {
			return map[string]any{"time": 1797279142.0, "domain": "dns-bypass-check-web-" + id + ".test", "client": map[string]string{"ip": ip}}
		}
		list := []map[string]any{q("aaaa1111", "192.168.1.50"), q("aaaa1111", "192.168.1.50")}
		if polls >= 3 {
			list = append([]map[string]any{q("cccc3333", "192.168.1.1")}, list...)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"queries": list})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var got []string
	err := Watch(ctx, Config{URL: srv.URL + "/api", Timeout: time.Second}, 10*time.Millisecond, func(s Sighting) {
		got = append(got, s.ID+" "+s.Client)
		if len(got) == 2 {
			cancel()
		}
	}, func(err error) { t.Errorf("unexpected failure: %v", err) })
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"aaaa1111 192.168.1.50", "cccc3333 192.168.1.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if logins != 2 {
		t.Errorf("logins = %d, want 2 (one after the session timed out)", logins)
	}
	if domains[0] != "dns-bypass-check-web-*" {
		t.Errorf("domain filter = %q", domains[0])
	}

	// Pi-hole v5 has no /api.
	v5 := httptest.NewServer(http.NotFoundHandler())
	defer v5.Close()
	err = Watch(context.Background(), Config{URL: v5.URL + "/api", Timeout: time.Second}, time.Second, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "v6") {
		t.Errorf("Pi-hole v5: err = %v", err)
	}
}

func TestWatchKeepsGoing(t *testing.T) {
	// The API fails from the second poll on, for outage polls.
	run := func(outage int) (found, warned int, err error) {
		polls := 0
		mux := http.NewServeMux()
		mux.HandleFunc("/api/auth", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":""}}`))
		})
		mux.HandleFunc("/api/config/misc/privacylevel", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"config":{"misc":{"privacylevel":0}}}`))
		})
		mux.HandleFunc("/api/queries", func(w http.ResponseWriter, r *http.Request) {
			polls++
			if polls > 1 && polls <= 1+outage {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if polls == 1 {
				_, _ = w.Write([]byte(`{"queries":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"queries":[{"domain":"dns-bypass-check-web-aaaa1111.test","client":{"ip":"192.168.1.50"}}]}`))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err = Watch(ctx, Config{URL: srv.URL + "/api", Timeout: time.Second}, time.Millisecond,
			func(Sighting) { found++; cancel() }, func(error) { warned++ })
		return found, warned, err
	}

	if found, warned, err := run(maxFailures - 1); err != nil || found != 1 || warned != 1 {
		t.Errorf("temporary failure: found %d, warned %d, err %v; want 1, 1, nil", found, warned, err)
	}
	if found, _, err := run(maxFailures); err == nil || found != 0 {
		t.Errorf("lasting failure: found %d, err %v; want an error", found, err)
	}
}
