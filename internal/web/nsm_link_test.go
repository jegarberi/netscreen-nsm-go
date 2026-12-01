package web

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nsp"
)

func TestNSMMatchesFirewall(t *testing.T) {
	old := lookupHost
	var lookups atomic.Int32
	release := make(chan struct{})
	lookupHost = func(_ context.Context, h string) ([]string, error) {
		lookups.Add(1)
		<-release // DNS is slow
		if h == "fw1.test" {
			return []string{"10.9.9.9", "192.168.1.1"}, nil
		}
		return nil, errors.New("no such host")
	}
	defer func() { lookupHost = old }()
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := fw.NewRegistry()
	reg.SetProbe(func(host, user, password string) fw.ProbeResult {
		return fw.ProbeResult{Host: host, OK: true}
	})
	reg.Load("fw1.test,u,p\nnope.test,u,p", nil)
	srv := &Server{reg: reg, db: db}

	paired := pairedNSMRow{IP: "192.168.1.1", Serial: "0129022007000032"}
	// Slow DNS must not hold up a page: matching answers at once, unmatched, and
	// repeated calls share the lookup in flight.
	done := make(chan bool)
	go func() {
		srv.nsmLinks([]pairedNSMRow{paired})
		done <- len(srv.nsmLinks([]pairedNSMRow{paired})) == 0
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Error("unresolved hostname matched")
		}
	case <-time.After(5 * time.Second):
		t.Error("matching blocked on DNS")
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); db.HostIPs("fw1.test") == nil || db.HostIPs("nope.test") == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("background lookups never stored")
		}
	}

	cases := []struct {
		name   string
		host   string
		serial string
		d      pairedNSMRow
		want   bool
	}{
		{"serial match, other ip", "10.0.0.9", "0129022007000032", paired, true},
		{"serial match wins over ip", "192.168.1.1", "0129022007000032", paired, true},
		{"serial differs, same ip", "192.168.1.1", "0000000000000000", paired, false},
		{"no serial, ip match", "192.168.1.1", "", paired, true},
		{"no serial on nsm side, ip match", "192.168.1.1", "0129022007000032", pairedNSMRow{IP: "192.168.1.1"}, true},
		{"no match", "192.168.1.2", "", paired, false},
		{"hostname resolves to ip", "fw1.test", "", paired, true},
		{"hostname resolves, other device", "fw1.test", "", pairedNSMRow{IP: "192.168.1.2"}, false},
		{"hostname, serial differs", "fw1.test", "0000000000000000", paired, false},
		{"hostname not loaded is never looked up", "stranger.test", "", paired, false},
		{"unresolvable hostname", "nope.test", "", paired, false},
		{"empty ip never matches", "", "", pairedNSMRow{}, false},
	}
	for _, c := range cases {
		if got := srv.nsmMatchesFirewall(c.host, c.serial, c.d); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if n := lookups.Load(); n != 2 {
		t.Errorf("expected one stored lookup per hostname, got %d lookups", n)
	}

	// Stored results survive a restart; only a refresh picks up a DNS change, and
	// a failed refresh keeps the last good IPs.
	refresh := func() string {
		srv := New(reg, db, fw.NewOps(reg, db), fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil))
		if rr := postFormReq(srv.Handler(), "/nsm/dns/refresh", nil, false); rr.Code != 303 {
			t.Fatalf("refresh = %d", rr.Code)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/nsm", nil))
		return rr.Body.String()
	}
	lookupHost = func(context.Context, string) ([]string, error) { return []string{"10.1.1.1"}, nil }
	srv = &Server{reg: reg, db: db}
	if got := srv.firewallIPs("fw1.test"); len(got) != 2 {
		t.Errorf("stored IPs not used: %v", got)
	}
	if b := refresh(); !strings.Contains(b, "Refresh DNS") || !strings.Contains(b, "10.1.1.1") {
		t.Error("refreshed IP not shown on /nsm")
	}
	lookupHost = func(context.Context, string) ([]string, error) { return nil, errors.New("dns is down") }
	if b := refresh(); !strings.Contains(b, "dns is down") {
		t.Error("failed lookup not shown on /nsm")
	}
	if got := srv.firewallIPs("fw1.test"); len(got) != 1 || got[0] != "10.1.1.1" {
		t.Errorf("failed refresh must keep last good IPs, got %v", got)
	}
}

// A snapshot requested from the NSM tab links a firewall by serial, and a later
// failed poll must not drop the link.
func TestNSMSnapshotToLink(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := fw.NewRegistry()
	reg.SetProbe(func(host, user, password string) fw.ProbeResult {
		return fw.ProbeResult{Host: host, OK: true}
	})
	reg.Load("10.5.0.7,u,p", nil)
	ops := fw.NewOps(reg, db)
	ops.SetRefreshDeviceHook(func(_ *fw.Monitor, host string) (fw.RefreshResult, error) {
		db.SaveSnapshot(host, nil, nil, nil, true, "", &fw.DeviceData{System: "Serial Number: 0129022007000777, Control Number: 0"})
		return fw.RefreshResult{}, nil
	})
	srv := New(reg, db, ops, fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil))
	h := srv.Handler()
	key, err := nsp.GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	id := [nsp.DeviceIDLen]byte{0x77}
	nsp.DeviceKeys.Put(&nsp.DeviceKeyRecord{ID: id, IP: "203.0.113.7", Serial: "0129022007000777", DevicePub: &key.RSAPublicKey, PairedAt: time.Now()})
	t.Cleanup(func() { nsp.DeviceKeys.DeleteHex(hex.EncodeToString(id[:])) })

	get := func(path string) string {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr.Body.String()
	}
	const linked = "<a href='/device?host=10.5.0.7'>10.5.0.7</a>"
	if b := get("/nsm"); !strings.Contains(b, "Snapshot to link") || strings.Contains(b, linked) {
		t.Fatal("unlinked firewall should offer a snapshot on /nsm")
	}
	if !strings.Contains(get("/"), "Snapshot to link") {
		t.Error("unlinked firewall should offer a snapshot on the firewalls card")
	}
	rr := postFormReq(h, "/device/refresh", url.Values{"host": {"10.5.0.7"}, "from": {"nsm"}}, false)
	loc, _ := url.Parse(rr.Header().Get("Location"))
	if rr.Code != 303 || loc.Path != "/nsm" {
		t.Fatalf("got %d to %q", rr.Code, rr.Header().Get("Location"))
	}
	srv.Tasks().Wait(loc.Query().Get("task"))
	db.SaveSnapshot("10.5.0.7", nil, nil, nil, false, "not fetched: no ping reply", nil)
	if b := get(loc.String()); !strings.Contains(b, linked) || strings.Contains(b, "Snapshot to link") || !strings.Contains(b, "id=task-card") {
		t.Error("firewall should be linked after the snapshot, despite a later failed poll")
	}
}
