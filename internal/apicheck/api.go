// Package apicheck implements check 7: whether a query this machine makes
// through its normal resolver shows up in Pi-hole's query log, using the
// Pi-hole v6 API. It is the end-to-end proof that this device's DNS really
// goes through Pi-hole.
package apicheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

const (
	checkID   = 7
	checkName = "Pi-hole sees this device's queries"
)

// Config tells the check how to reach the API.
type Config struct {
	URL      string // e.g. https://pi.hole/api
	Password string // app password; empty if the API has none
	Insecure bool   // skip TLS certificate verification
	Timeout  time.Duration
	// SeveralPiholes says there is more than one Pi-hole: URL only shows the
	// log of one of them.
	SeveralPiholes bool
}

// Run performs the check. Lookup resolves a name through this machine's
// normal resolver; it is a parameter so tests can replace it.
func Run(ctx context.Context, cfg Config, lookup func(context.Context, string) error) report.Result {
	res := report.Result{ID: checkID, Name: checkName}
	if cfg.URL == "" {
		res.Status = report.Skipped
		res.Summary = "Pass -api (for example https://pi.hole/api) and an app password to enable this check."
		return res
	}
	if w := PlainHTTPWarning(cfg.URL); w != "" {
		res.Details = append(res.Details, w)
	}
	c := newClient(cfg)
	if err := c.login(ctx, cfg.Password); err != nil {
		res.Status = report.Skipped
		res.Summary = "Could not log in to the Pi-hole API: " + err.Error()
		var netErr net.Error
		var status statusError
		if errors.As(err, &status) && status.code == http.StatusNotFound {
			res.Summary = "This check needs Pi-hole v6: " + cfg.URL + " has no v6 API (Pi-hole v5's API is different). Update Pi-hole, or check the URL."
		} else if errors.As(err, &netErr) || errors.Is(err, syscall.ECONNREFUSED) {
			res.Details = append(res.Details, "the API did not answer: check the URL and port (Pi-hole's webserver.port), and whether a firewall on the Pi-hole host only allows the API locally; if so, run the tool on the Pi-hole host with -api http://127.0.0.1:<port>/api")
		}
		return res
	}
	defer c.logout()

	if err := c.domainsVisible(ctx); err != nil {
		res.Status = report.Skipped
		res.Summary = err.Error() + "."
		return res
	}

	name, err := uniqueName()
	if err != nil {
		res.Status = report.Skipped
		res.Summary = err.Error()
		return res
	}
	// The name doesn't exist, so the lookup fails; only the query matters.
	_ = lookup(ctx, name)

	// FTL logs the query right away, but give it a moment.
	var clients []string
	for range 5 {
		time.Sleep(400 * time.Millisecond)
		clients, err = c.queries(ctx, strings.TrimSuffix(name, "."))
		if err != nil {
			res.Status = report.Skipped
			res.Summary = "Could not read Pi-hole's query log: " + err.Error()
			return res
		}
		if len(clients) > 0 {
			break
		}
	}

	if len(clients) == 0 && cfg.SeveralPiholes {
		res.Status = report.Warn
		res.Summary = "A query from this device is not in this Pi-hole's log: it went to another Pi-hole, or somewhere else."
		res.Details = append(res.Details, "test name "+strings.TrimSuffix(name, ".")+" is not in the query log of "+cfg.URL)
		res.Fix = "Run the tool again with -api pointing at each of the other Pi-holes. If none of them logs the query, check which DNS server this device uses (on Linux: resolvectl status or /etc/resolv.conf)."
		return res
	}
	if len(clients) == 0 {
		res.Status = report.Open
		res.Summary = "A query from this device did not reach Pi-hole: its DNS goes somewhere else."
		res.Details = append(res.Details, "test name "+strings.TrimSuffix(name, ".")+" is not in Pi-hole's query log")
		res.Fix = "Check which DNS server this device uses (on Linux: resolvectl status or /etc/resolv.conf) and point it at Pi-hole, usually by fixing what DHCP hands out (check 3)."
		return res
	}
	res.Status = report.OK
	res.Summary = "Pi-hole logged a test query made through this device's normal resolver."
	res.Details = append(res.Details, "logged as coming from "+strings.Join(clients, ", "))
	return res
}

// PlainHTTPWarning warns when the API URL would send the app password (and
// the session id it returns) over the network in clear text. Plain HTTP to a
// loopback address never leaves this machine, so it needs no warning.
func PlainHTTPWarning(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return ""
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil && (addr.IsLoopback() || addr.IsUnspecified()) {
		return ""
	}
	return "warning: -api uses plain http:// to " + host + ", so the app password is sent in clear text across the network; use https://" + host + "/api with -api-insecure for Pi-hole's self-signed certificate, or run the tool on the Pi-hole host with -api http://127.0.0.1:<port>/api"
}

func uniqueName() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// .test is reserved (RFC 2606) and never resolves.
	return "dns-bypass-check-" + hex.EncodeToString(b) + ".test.", nil
}

// SystemLookup resolves name through the resolver configured on this
// machine, as any program on it would.
func SystemLookup(ctx context.Context, name string) error {
	_, err := net.DefaultResolver.LookupHost(ctx, name)
	return err
}

type client struct {
	base string
	http *http.Client
	sid  string
}

func newClient(cfg Config) *client {
	return &client{base: strings.TrimRight(cfg.URL, "/"), http: &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec // opt-in for self-signed Pi-hole certificates
		},
	}}
}

func (c *client) login(ctx context.Context, password string) error {
	var out struct {
		Session struct {
			Valid   bool   `json:"valid"`
			SID     string `json:"sid"`
			Message string `json:"message"`
		} `json:"session"`
	}
	body, _ := json.Marshal(map[string]string{"password": password})
	if err := c.do(ctx, http.MethodPost, "/auth", body, &out); err != nil {
		return err
	}
	if !out.Session.Valid {
		if out.Session.Message != "" {
			return errors.New(out.Session.Message)
		}
		return errors.New("wrong password")
	}
	c.sid = out.Session.SID // empty when the API has no password
	return nil
}

func (c *client) logout() {
	if c.sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.do(ctx, http.MethodDelete, "/auth", nil, nil)
}

// domainsVisible returns an error when Pi-hole hides the domains in its query
// log, where the test names could never be found.
func (c *client) domainsVisible(ctx context.Context) error {
	var out struct {
		Config struct {
			Misc struct {
				PrivacyLevel int `json:"privacylevel"`
			} `json:"misc"`
		} `json:"config"`
	}
	if err := c.do(ctx, http.MethodGet, "/config/misc/privacylevel", nil, &out); err != nil {
		return fmt.Errorf("Could not read Pi-hole's privacy level: %w", err)
	}
	if level := out.Config.Misc.PrivacyLevel; level > 0 {
		return fmt.Errorf("Pi-hole hides the domains in its query log (misc.privacylevel is %d), so the test name can't be found there. It has to be 0 for this to work", level)
	}
	return nil
}

func (c *client) queries(ctx context.Context, domain string) ([]string, error) {
	var out struct {
		Queries []struct {
			Client struct {
				IP   string `json:"ip"`
				Name string `json:"name"`
			} `json:"client"`
		} `json:"queries"`
	}
	path := "/queries?length=10&domain=" + url.QueryEscape(domain)
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	// A lookup usually sends two queries (A and AAAA): list each client once.
	var clients []string
	seen := map[string]bool{}
	for _, q := range out.Queries {
		s := q.Client.IP
		if q.Client.Name != "" && q.Client.Name != q.Client.IP {
			s += " (" + q.Client.Name + ")"
		}
		if !seen[s] {
			seen[s] = true
			clients = append(clients, s)
		}
	}
	return clients, nil
}

func (c *client) do(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sid != "" {
		req.Header.Set("X-FTL-SID", c.sid)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusUnauthorized && path == "/auth" && method == http.MethodPost {
		// Pi-hole answers a wrong password with 401 and a session body.
		if out != nil && json.Unmarshal(data, out) == nil {
			return nil
		}
	}
	if resp.StatusCode/100 != 2 {
		return statusError{method: method, path: path, code: resp.StatusCode}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

type statusError struct {
	method, path string
	code         int
}

func (e statusError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d", e.method, e.path, e.code)
}
