package fw

import (
	"testing"
	"time"
)

func TestNSMMetricsFilterAndRetention(t *testing.T) {
	db, err := OpenDB(t.TempDir() + "/m.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now()
	db.SaveNSMMetric(NSMMetric{Time: now, IP: "192.168.1.1", Kind: "cpu", Subject: "CPU Usage High"})
	db.SaveNSMMetric(NSMMetric{Time: now, IP: "192.168.1.2", Kind: "drop", Subject: "Pckt Dropped"})
	// Older than the 30-day retention: must not be returned.
	db.SaveNSMMetric(NSMMetric{Time: now.Add(-31 * 24 * time.Hour), IP: "192.168.1.1", Kind: "cpu"})

	if got := db.NSMMetrics(nil, "", 100); len(got) != 2 {
		t.Fatalf("all devices: got %d rows, want 2", len(got))
	}
	if got := db.NSMMetrics([]string{"192.168.1.1"}, "", 100); len(got) != 1 || got[0].Kind != "cpu" {
		t.Fatalf("filter by ip: got %+v", got)
	}
	if got := db.NSMMetrics(nil, "drop", 100); len(got) != 1 {
		t.Fatalf("filter by kind: got %d rows, want 1", len(got))
	}
	if got := db.NSMMetrics([]string{}, "", 100); got != nil {
		t.Fatalf("empty ip list should match nothing, got %d rows", len(got))
	}
}

// Queued metrics must not need the main DB lock, and must survive Close.
func TestNSMMetricsQueued(t *testing.T) {
	path := t.TempDir() + "/m.db"
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	db.mu.Lock() // a slow write elsewhere
	done := make(chan struct{})
	go func() {
		for range 1000 {
			db.SaveNSMMetric(NSMMetric{IP: "10.0.0.1", Kind: "drop"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("SaveNSMMetric waits for the DB lock")
	}
	db.mu.Unlock()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = OpenDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n := len(db.NSMMetrics(nil, "", 5000)); n != 1000 {
		t.Errorf("got %d metrics after reopen, want 1000", n)
	}
}

// The in-memory copies must follow writes, including "no row yet".
func TestCachedReadsFollowWrites(t *testing.T) {
	db, err := OpenDB(t.TempDir() + "/m.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.HostIPs("h") != nil || db.LatestSystem("h") != "" {
		t.Fatal("expected nothing stored")
	}
	for _, v := range []string{"10.0.0.1", "10.0.0.2"} {
		db.SaveHostIPs("h", []string{v}, "")
		db.SaveSnapshot("h", nil, nil, nil, true, "", &DeviceData{System: v})
		db.SaveSnapshot("h", nil, nil, nil, false, "failed poll", nil)
		if h := db.HostIPs("h"); h == nil || len(h.IPs) != 1 || h.IPs[0] != v {
			t.Errorf("stale HostIPs: %+v", h)
		}
		if got := db.LatestSystem("h"); got != v {
			t.Errorf("stale system %q, want %q", got, v)
		}
	}
}
