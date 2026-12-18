package apicheck

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// recent is how lately Pi-hole's host must have seen a device for it to count
// as being on the network. FTL reads the host's neighbour table every minute.
const recent = time.Hour

// localInterface matches the interfaces of Docker and the loopback: what is
// behind them are containers on the Pi-hole host, not devices on the network.
var localInterface = regexp.MustCompile(`^(lo|docker\d+|br-[0-9a-f]{12}|veth.*)$`)

// device is one entry of Pi-hole's network table.
type device struct {
	Interface string `json:"interface"`
	LastQuery int64  `json:"lastQuery"`
	Vendor    string `json:"macVendor"`
	IPs       []struct {
		IP       string `json:"ip"`
		Name     string `json:"name"`
		LastSeen int64  `json:"lastSeen"`
	} `json:"ips"`
}

// Silent implements check 8: devices that are on the network and used to ask
// Pi-hole, but have sent it no query for longer than silent.
func Silent(ctx context.Context, cfg Config, silent time.Duration, pihole []netip.Addr) report.Result {
	res := report.Result{ID: 8, Name: "Devices that stopped asking Pi-hole"}
	c := newClient(cfg)
	if err := c.login(ctx, cfg.Password); err != nil {
		res.Status = report.Skipped
		res.Summary = "Could not log in to the Pi-hole API: " + err.Error()
		return res
	}
	defer c.logout()
	var out struct {
		Devices []device `json:"devices"`
	}
	if err := c.do(ctx, http.MethodGet, "/network/devices?max_devices=1000&max_addresses=5", nil, &out); err != nil {
		res.Status = report.Skipped
		res.Summary = "Could not read Pi-hole's network table: " + err.Error()
		return res
	}
	return evaluateSilent(res, out.Devices, time.Now(), silent, pihole, cfg.SeveralPiholes)
}

func evaluateSilent(res report.Result, devices []device, now time.Time, silent time.Duration, pihole []netip.Addr, severalPiholes bool) report.Result {
	isPihole := map[string]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("").String()] = true
	}
	present := 0
next:
	for _, d := range devices {
		if len(d.IPs) == 0 || localInterface.MatchString(d.Interface) {
			continue
		}
		// The API lists the address seen last first.
		ip := d.IPs[0]
		if now.Sub(time.Unix(ip.LastSeen, 0)) > recent {
			continue
		}
		name := ""
		for _, i := range d.IPs {
			if isPihole[i.IP] {
				continue next
			}
			if name == "" {
				name = i.Name
			}
		}
		present++
		if now.Sub(time.Unix(d.LastQuery, 0)) <= silent {
			continue
		}
		line := ip.IP
		var about []string
		for _, s := range []string{name, d.Vendor} {
			if s != "" {
				about = append(about, s)
			}
		}
		if len(about) > 0 {
			line += " (" + strings.Join(about, ", ") + ")"
		}
		if d.LastQuery == 0 {
			line += ": no query on record"
		} else {
			line += ": last query on " + time.Unix(d.LastQuery, 0).Format("2006-01-02 15:04")
		}
		res.Details = append(res.Details, line)
	}
	switch {
	case present == 0:
		res.Status = report.Skipped
		res.Summary = "Pi-hole's network table has no device seen in the last hour."
	case len(res.Details) == 0:
		res.Status = report.OK
		res.Summary = fmt.Sprintf("Every device Pi-hole knows and has seen in the last hour (%d) sent it a query in the last %s. Devices that never asked Pi-hole aren't in its table.", present, short(silent))
	default:
		res.Status = report.Warn
		res.Summary = fmt.Sprintf("Some devices seen in the last hour (%d of %d) sent Pi-hole no query in the last %s. They may use another DNS server, or just be idle or asleep.", len(res.Details), present, short(silent))
		res.Fix = "Use the device for a moment and run this again, or check it from its browser with -watch. If it stays silent, the open checks above are the likely ways out; also look for a DNS server set by hand, Private DNS or a VPN on it."
		if severalPiholes {
			res.Fix += " With more than one Pi-hole, it may be asking the other one: run this with -api pointing at that one too."
		}
	}
	return res
}

// short prints a duration without the zero units: 6h, not 6h0m0s.
func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
