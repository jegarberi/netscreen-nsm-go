package fw

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestIfRRA(t *testing.T) {
	d, err := OpenDB(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetLogger(t.Logf)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	save := func(min int, in, out int) {
		d.SaveNSMMetric(NSMMetric{Time: day.Add(time.Duration(min) * time.Minute), IP: "10.0.0.1", Kind: "interface",
			Subject: "ethernet0/1", Summary: fmt.Sprintf("ifindex=7 in_bytes=%d out_bytes=%d", in, out)})
	}
	save(0, 0, 0)
	save(15, 900, 0)   // 8 bps in
	save(30, 3600, 0)  // 24 bps in
	save(45, 100, 0)   // counter reset: no point
	save(60, 1000, 90) // next hour: 8 bps in, 0.8 out

	h := d.IfRRA(nil, time.Hour, day.Add(-time.Hour))
	if len(h) != 2 || h[0].In != 16 || h[0].InMax != 24 || h[1].In != 8 || h[1].Out != 0.8 {
		t.Fatalf("hourly: %+v", h)
	}
	if dd := d.IfRRA(nil, 24*time.Hour, day.Add(-time.Hour)); len(dd) != 1 || dd[0].In != (8+24+8)/3.0 || !dd[0].Time.Equal(day) {
		t.Fatalf("daily: %+v", dd)
	}
	if d.IfRRA([]string{"10.9.9.9"}, time.Hour, day) != nil {
		t.Fatal("ip filter")
	}
}
