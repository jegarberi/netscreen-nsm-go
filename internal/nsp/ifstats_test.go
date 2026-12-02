package nsp

import (
	"strings"
	"testing"
	"time"
)

func TestInterfaceStatsPoll(t *testing.T) {
	req, err := Parse(BuildInterfaceStatsReq(OIDInterfaceStatsLong, "0162012345678901", 3, 5))
	if err != nil || req.PDU != PDUGetReq || len(req.Varbinds) != 1 || req.Varbinds[0].OID != OIDInterfaceStatsLong {
		t.Fatalf("request: %v %+v", err, req)
	}

	// Reply: two interface rows, columns per OID_INTERFACE_STATS_ALL_LONG_EXT.
	var val []byte
	for _, idx := range []int{1, 7} {
		cols := []Column{{TString, "0162012345678901"}, {TInt, idx},
			{TLong, int64(1000 * idx)}, {TLong, int64(2000 * idx)}, {TLong, int64(3)}, {TLong, int64(4)}}
		for range 5 {
			cols = append(cols, Column{TInt, 0})
		}
		cols = append(cols, Column{TDateTime, 0}, Column{TInt, 0}, Column{TInt, 0}, Column{TInt, 0})
		row, err := EncodeRow(cols)
		if err != nil {
			t.Fatal(err)
		}
		val = append(val, row...)
	}
	val = append(val, EOM...)
	m, err := Parse(Build(PDUGetRes, 9, []Varbind{VBBytes(OIDInterfaceStatsLong, val)}, 3, 0))
	if err != nil {
		t.Fatal(err)
	}

	var names []byte
	for _, n := range []struct {
		name string
		idx  int
	}{{"ethernet0/0", 1}, {"ethernet0/1", 7}} {
		row, err := EncodeRow([]Column{{TString, "0162012345678901"}, {TString, n.name}, {TInt, n.idx},
			{TInt, 0}, {TInt, 0}, {TInt, 0}, {TString, "Trust"}, {TInt, 0}, {TInt, 0}, {TInt, 0}, {TInt, 0}})
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, row...)
	}
	recordInterfaceMetrics("10.0.0.1", must(t, Build(PDUGetRes, 8, []Varbind{VBBytes(OIDDevIf, append(names, EOM...))}, 3, 0)))

	var got []Metric
	MetricSink = func(m Metric) { got = append(got, m) }
	defer func() { MetricSink = nil }()
	recordInterfaceMetrics("10.0.0.1", m)
	if len(got) != 2 || got[1].Subject != "ethernet0/1" || !strings.Contains(got[1].Summary, "ifindex=7 in_bytes=7000 out_bytes=14000") {
		t.Fatalf("metrics: %+v", got)
	}
}

func must(t *testing.T, b []byte) *Message {
	t.Helper()
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPollInterfacesNow(t *testing.T) {
	if PollInterfacesNow("10.9.9.9") {
		t.Fatal("unknown device reported as polled")
	}
	sent := make(chan []byte, 4)
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		pollInterfaces(done, "10.9.9.9", "0162012345678901", 3, func(b []byte) error { sent <- b; return nil }, func(string, ...any) {})
		close(exited)
	}()
	for !PollInterfacesNow("10.9.9.9") { // wait for the poller to register
		time.Sleep(time.Millisecond)
	}
	for range 2 { // OID_DEV_IF then the stats request
		select {
		case <-sent:
		case <-time.After(2 * time.Second):
			t.Fatal("poke did not poll")
		}
	}
	close(done)
	<-exited
	if PollInterfacesNow("10.9.9.9") {
		t.Fatal("closed session still registered")
	}
}
