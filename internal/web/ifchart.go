package web

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nsp"
)

// ifRanges are the chart ranges, RRDtool style: the short ones from raw polls,
// the long ones from the hourly and daily archives (fw.IfArchives).
var ifRanges = []struct {
	Val, Label string
	Window     time.Duration
	Step       time.Duration // archive step; 0 = raw polls
}{
	{"day", "24 h", 24 * time.Hour, 0},
	{"week", "7 days", 7 * 24 * time.Hour, 0},
	{"month", "Month", 31 * 24 * time.Hour, time.Hour},
	{"year", "Year", 366 * 24 * time.Hour, 24 * time.Hour},
	{"10y", "10 years", 3653 * 24 * time.Hour, 24 * time.Hour},
}

// maxChartPoints bounds the points drawn per line; denser data is averaged.
const maxChartPoints = 400

// ifRates turns raw interface counters (any order) into throughput. A counter
// that goes down (reboot or wrap) skips that point instead of plotting a
// negative rate.
func ifRates(metrics []fw.NSMMetric, since time.Time) []fw.IfRate {
	type sample struct {
		t       time.Time
		in, out float64
	}
	series := map[[2]string][]sample{}
	for _, m := range metrics {
		if m.Kind != "interface" || m.Time.Before(since) {
			continue
		}
		if in, out, ok := fw.ParseIfCounters(m.Summary); ok {
			k := [2]string{m.IP, m.Subject}
			series[k] = append(series[k], sample{m.Time, in, out})
		}
	}
	var out []fw.IfRate
	for k, ss := range series {
		sort.Slice(ss, func(i, j int) bool { return ss[i].t.Before(ss[j].t) })
		for i := 1; i < len(ss); i++ {
			dt := ss[i].t.Sub(ss[i-1].t).Seconds()
			din, dout := ss[i].in-ss[i-1].in, ss[i].out-ss[i-1].out
			if dt <= 0 || din < 0 || dout < 0 {
				continue
			}
			r := fw.IfRate{IP: k[0], Iface: k[1], Time: ss[i].t, In: din * 8 / dt, Out: dout * 8 / dt}
			r.InMax, r.OutMax = r.In, r.Out
			out = append(out, r)
		}
	}
	return out
}

// bps formats a bit rate with an SI prefix.
func bps(v float64) string {
	for _, u := range []string{"bps", "kbps", "Mbps", "Gbps"} {
		if v < 1000 || u == "Gbps" {
			if v < 10 && u != "bps" {
				return fmt.Sprintf("%.1f %s", v, u)
			}
			return fmt.Sprintf("%.0f %s", v, u)
		}
		v /= 1000
	}
	return ""
}

// downsample averages points (oldest first) into buckets of width w, keeping
// each bucket's peak.
func downsample(pts []fw.IfRate, since time.Time, w time.Duration) []fw.IfRate {
	var out []fw.IfRate
	n := 0.0
	for _, p := range pts {
		b := since.Add(p.Time.Sub(since) / w * w)
		if len(out) > 0 && out[len(out)-1].Time.Equal(b) {
			o := &out[len(out)-1]
			o.In, o.Out = (o.In*n+p.In)/(n+1), (o.Out*n+p.Out)/(n+1)
			o.InMax, o.OutMax = math.Max(o.InMax, p.InMax), math.Max(o.OutMax, p.OutMax)
			n++
			continue
		}
		p.Time, n = b, 1
		out = append(out, p)
	}
	return out
}

// interfaceCharts renders one in/out throughput chart per interface with
// traffic in the range. step is the data's spacing, used to break lines over
// gaps (device offline, server down) instead of drawing across them.
func interfaceCharts(rates []fw.IfRate, now time.Time, window, step time.Duration) string {
	since := now.Add(-window)
	byIface := map[[2]string][]fw.IfRate{}
	for _, r := range rates {
		if !r.Time.Before(since) {
			k := [2]string{r.IP, r.Iface}
			byIface[k] = append(byIface[k], r)
		}
	}
	var keys [][2]string
	ips := map[string]bool{}
	idle := 0
	for k, pts := range byIface {
		busy := false
		for _, p := range pts {
			busy = busy || p.InMax > 0 || p.OutMax > 0
		}
		if !busy {
			idle++
			continue
		}
		keys = append(keys, k)
		ips[k[0]] = true
	}
	if len(keys) == 0 {
		return "<p class=muted>No interface traffic recorded in this range yet. 24 h and 7 days need two polls of an interface; " +
			"month, year and 10 years fill in as hourly and daily averages build up.</p>"
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][1]+keys[i][0] < keys[j][1]+keys[j][0] })

	bucket := max(window/maxChartPoints, step)
	gap := 2 * bucket
	timeFmt := "Jan 2 15:04"
	if window > 31*24*time.Hour {
		timeFmt = "2006-01-02"
	}

	const w, h, padL, padB, padT = 320.0, 120.0, 4.0, 16.0, 14.0
	x := func(t time.Time) float64 { return padL + (w-padL*2)*t.Sub(since).Seconds()/window.Seconds() }

	var b strings.Builder
	b.WriteString("<div class=iflegend><span><i class=s1></i>In</span><span><i class=s2></i>Out</span>" +
		"<span class=muted>average per point; hover for the peak</span></div><div class=ifcharts>")
	for _, k := range keys {
		name := k[1]
		if len(ips) > 1 {
			name += " · " + k[0]
		}
		pts := downsample(byIface[k], since, bucket)
		top := 0.0
		for _, p := range pts {
			top = math.Max(top, math.Max(p.In, p.Out))
		}
		if top == 0 {
			top = 1
		}
		y := func(v float64) float64 { return h - padB - (h-padB-padT)*v/top }
		path := func(get func(fw.IfRate) float64) string {
			var s strings.Builder
			for i, p := range pts {
				cmd := "L"
				if i == 0 || p.Time.Sub(pts[i-1].Time) > gap {
					cmd = "M"
				}
				fmt.Fprintf(&s, "%s%.1f,%.1f", cmd, x(p.Time), y(get(p)))
			}
			return s.String()
		}
		last := pts[len(pts)-1]
		fmt.Fprintf(&b, "<figure class=ifchart><figcaption><b>%s</b><span class=muted>in %s · out %s</span></figcaption>"+
			"<svg viewBox='0 0 %.0f %.0f' role=img aria-label='%s throughput'>"+
			"<text x=%.0f y=10 class=ax>%s</text>"+
			"<line x1=%.0f x2=%.0f y1=%.1f y2=%.1f class=base />"+
			"<text x=%.0f y=%.0f class=ax>%s</text><text x=%.0f y=%.0f class=ax text-anchor=end>now</text>"+
			"<path class=s1 d='%s'/><path class=s2 d='%s'/>",
			esc(name), bps(last.In), bps(last.Out), w, h, attrEsc(name),
			padL, esc(bps(top)),
			padL, w-padL, h-padB, h-padB,
			padL, h-3, since.Local().Format(timeFmt), w-padL, h-3,
			path(func(p fw.IfRate) float64 { return p.In }), path(func(p fw.IfRate) float64 { return p.Out }))
		// Hover: a full-height strip per point carries its tooltip.
		for i, p := range pts {
			x0, x1 := x(p.Time), x(p.Time)
			if i > 0 {
				x0 = (x(pts[i-1].Time) + x(p.Time)) / 2
			}
			if i < len(pts)-1 {
				x1 = (x(p.Time) + x(pts[i+1].Time)) / 2
			}
			fmt.Fprintf(&b, "<rect class=hit x=%.1f y=0 width=%.1f height=%.0f><title>%s\nin %s (peak %s)\nout %s (peak %s)</title></rect>",
				x0, math.Max(x1-x0, 2), h-padB, p.Time.Local().Format(timeFmt), bps(p.In), bps(p.InMax), bps(p.Out), bps(p.OutMax))
		}
		b.WriteString("</svg></figure>")
	}
	b.WriteString("</div>")
	if idle > 0 {
		fmt.Fprintf(&b, "<p class=hint>%d interface(s) with no traffic not shown.</p>", idle)
	}
	return b.String()
}

// interfaceChartsFor loads the range's data for some device IPs and renders it.
// The range buttons link to base + "&range=..."; from tells /metrics/poll which
// page to return to.
func (s *Server) interfaceChartsFor(host string, ips []string, rng, base, from string, now time.Time) string {
	r := ifRanges[0]
	for _, c := range ifRanges {
		if c.Val == rng {
			r = c
		}
	}
	var opts strings.Builder
	for _, c := range ifRanges {
		cls := "btn"
		if c.Val == r.Val {
			cls = "btn primary"
		}
		fmt.Fprintf(&opts, "<a href='%s&amp;range=%s' class='%s'>%s</a>", attrEsc(base), c.Val, cls, c.Label)
	}
	var rates []fw.IfRate
	step := r.Step
	if step == 0 {
		// ponytail: up to 200000 raw rows (a week of ~300 interfaces at 15 min).
		rates = ifRates(s.db.NSMMetrics(ips, "interface", 200000), now.Add(-r.Window))
		step = nsp.InterfacePollInterval
	} else {
		rates = s.db.IfRRA(ips, step, now.Add(-r.Window))
	}
	poll := fmt.Sprintf("<form method=post action=/metrics/poll class=ifpoll><input type=hidden name=host value='%s'>"+
		"<input type=hidden name=range value='%s'><input type=hidden name=from value='%s'><button type=submit class=btn title='Ask the firewall for its interface counters now'>Poll now</button></form>",
		attrEsc(host), r.Val, attrEsc(from))
	return "<div class=ifranges>" + opts.String() + poll + "</div>" + pollStatusHTML(ips) + interfaceCharts(rates, now, r.Window, step)
}

// pollStatusHTML says, per device, how its latest interface poll went.
func pollStatusHTML(ips []string) string {
	var b strings.Builder
	for _, ip := range ips {
		st, polled := nsp.InterfacePollStatus(ip)
		switch {
		case !nsp.InterfacePollerRunning(ip):
			fmt.Fprintf(&b, "<p class=hint>%s is not connected to NSM, so it is not being polled.", esc(ip))
			if polled {
				fmt.Fprintf(&b, " Its last poll, at %s: names: %s; counters: %s.", st.Sent.Local().Format("Jan 2 15:04:05"), esc(st.Names), esc(st.Stats))
			}
			b.WriteString("</p>")
		case !polled:
			fmt.Fprintf(&b, "<p class=hint>%s is connected; its first poll is due within a minute of connecting.</p>", esc(ip))
		default:
			fmt.Fprintf(&b, "<p class=hint>Last poll of %s at %s: names: %s; counters: %s.</p>",
				esc(ip), st.Sent.Local().Format("Jan 2 15:04:05"), esc(st.Names), esc(st.Stats))
		}
	}
	return b.String()
}
