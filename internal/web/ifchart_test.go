package web

import (
	"strings"
	"testing"
	"time"

	"juniper/internal/fw"
)

func TestInterfaceCharts(t *testing.T) {
	now := time.Now()
	m := func(ago time.Duration, subj, sum string) fw.NSMMetric {
		return fw.NSMMetric{Time: now.Add(-ago), IP: "10.0.0.1", Kind: "interface", Subject: subj, Summary: sum}
	}
	ms := []fw.NSMMetric{ // newest first, as the DB returns them
		m(0, "ethernet0/1", "ifindex=7 in_bytes=1000 out_bytes=500"), // counter reset: skipped
		m(15*time.Minute, "ethernet0/1", "ifindex=7 in_bytes=1900000 out_bytes=900"),
		m(30*time.Minute, "ethernet0/1", "ifindex=7 in_bytes=100000 out_bytes=0"),
		m(15*time.Minute, "ethernet0/2", "ifindex=8 in_bytes=5 out_bytes=5"),
		m(30*time.Minute, "ethernet0/2", "ifindex=8 in_bytes=5 out_bytes=5"),
	}
	r := ifRates(ms, now.Add(-time.Hour))
	var p []fw.IfRate
	for _, x := range r {
		if x.Iface == "ethernet0/1" {
			p = append(p, x)
		}
	}
	if len(p) != 1 || p[0].In != 1800000*8/900.0 || p[0].Out != 900*8/900.0 {
		t.Fatalf("rates: %+v", p)
	}
	html := interfaceCharts(r, now, 24*time.Hour, 15*time.Minute)
	if !strings.Contains(html, "<b>ethernet0/1</b>") || strings.Contains(html, "<b>ethernet0/2</b>") ||
		!strings.Contains(html, "1 interface(s) with no traffic") || !strings.Contains(html, "in 16 kbps") {
		t.Fatal(html)
	}
}

func TestDownsampleKeepsPeak(t *testing.T) {
	since := time.Unix(0, 0)
	pts := []fw.IfRate{
		{Time: since.Add(10 * time.Minute), In: 10, InMax: 10},
		{Time: since.Add(50 * time.Minute), In: 30, InMax: 30},
		{Time: since.Add(70 * time.Minute), In: 5, InMax: 5},
	}
	d := downsample(pts, since, time.Hour)
	if len(d) != 2 || d[0].In != 20 || d[0].InMax != 30 || !d[1].Time.Equal(since.Add(time.Hour)) {
		t.Fatalf("%+v", d)
	}
}

func TestInterfaceChartsForLinks(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &Server{db: db}
	html := s.interfaceChartsFor("fw1", []string{"10.0.0.1"}, "month", "/device?host=fw1", "device", time.Now())
	for _, want := range []string{
		"<a href='/device?host=fw1&amp;range=day' class='btn'>24 h</a>",
		"<a href='/device?host=fw1&amp;range=month' class='btn primary'>Month</a>",
		"name=range value='month'", "name=from value='device'",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q in %s", want, html)
		}
	}
}
