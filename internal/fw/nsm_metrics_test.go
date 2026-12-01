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
