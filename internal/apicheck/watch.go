package apicheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// PageURL is the static page that makes a browser look up a test name. It
// only runs JavaScript in the browser; nothing is sent anywhere but the
// device's own DNS server.
const PageURL = "https://aveigavazquez.github.io/dns-bypass-check/"

// webPrefix starts every name the page looks up: webPrefix + id + ".test".
const webPrefix = "dns-bypass-check-web-"

var webName = regexp.MustCompile(`^` + webPrefix + `([0-9a-f]{8,16})\.test$`)

// Sighting is a test lookup from the page, as Pi-hole logged it.
type Sighting struct {
	Time   time.Time `json:"time"`
	ID     string    `json:"id"`
	Client string    `json:"client"`
	Name   string    `json:"name,omitempty"`
}

// maxFailures is how many polls in a row may fail before Watch gives up: a
// minute or more at one poll every 2 s, enough for Pi-hole to restart.
const maxFailures = 30

// Watch logs in to the API and calls found once for every device that looks
// up a test name from the page, until ctx is done. It also reports lookups
// from the minute before the call, which covers a page opened just before
// and a clock on this machine that runs a little ahead of Pi-hole's. When the
// API stops answering it calls failing once and keeps trying; lookups logged
// in the meantime are reported when it's back.
func Watch(ctx context.Context, cfg Config, every time.Duration, found func(Sighting), failing func(error)) error {
	c := &client{base: strings.TrimRight(cfg.URL, "/"), http: &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec // opt-in for self-signed Pi-hole certificates
		},
	}}
	if err := c.login(ctx, cfg.Password); err != nil {
		var status statusError
		if errors.As(err, &status) && status.code == http.StatusNotFound {
			return fmt.Errorf("%s has no Pi-hole v6 API (Pi-hole v5's API is different)", cfg.URL)
		}
		return fmt.Errorf("could not log in to the Pi-hole API: %w", err)
	}
	defer c.logout()
	if err := c.domainsVisible(ctx); err != nil {
		return err
	}

	since := time.Now().Add(-time.Minute)
	seen := map[string]bool{}
	failures := 0
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		list, err := c.webQueries(ctx, since)
		var status statusError
		if errors.As(err, &status) && status.code == http.StatusUnauthorized {
			// The session timed out: log in again and carry on.
			if err = c.login(ctx, cfg.Password); err == nil {
				list, err = c.webQueries(ctx, since)
			}
		}
		if err != nil && ctx.Err() == nil {
			err = fmt.Errorf("could not read Pi-hole's query log: %w", err)
			if failures++; failures == maxFailures {
				return err
			}
			if failures == 1 {
				failing(err)
			}
		} else {
			failures = 0
		}
		for _, s := range list {
			if key := s.ID + " " + s.Client; !seen[key] {
				seen[key] = true
				found(s)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// logEntry is one query in the API's /queries answer.
type logEntry struct {
	Time   float64 `json:"time"`
	Domain string  `json:"domain"`
	Client struct {
		IP   string `json:"ip"`
		Name string `json:"name"`
	} `json:"client"`
}

// webQueries lists the test lookups logged since the given time, oldest
// first. A lookup usually comes as several queries (A, AAAA, HTTPS).
func (c *client) webQueries(ctx context.Context, since time.Time) ([]Sighting, error) {
	var out struct {
		Queries []logEntry `json:"queries"`
	}
	path := fmt.Sprintf("/queries?length=500&from=%d&domain=%s", since.Unix(), url.QueryEscape(webPrefix+"*"))
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return parseWeb(out.Queries), nil
}

// parseWeb keeps the test lookups, oldest first (the API lists the newest
// query first).
func parseWeb(queries []logEntry) []Sighting {
	var list []Sighting
	for i := len(queries) - 1; i >= 0; i-- {
		q := queries[i]
		m := webName.FindStringSubmatch(strings.ToLower(strings.TrimSuffix(q.Domain, ".")))
		if m == nil {
			continue
		}
		s := Sighting{
			Time:   time.Unix(0, int64(q.Time*1e9)),
			ID:     m[1],
			Client: q.Client.IP,
		}
		if q.Client.Name != "" && q.Client.Name != q.Client.IP {
			s.Name = q.Client.Name
		}
		list = append(list, s)
	}
	return list
}
