package nsp

import "testing"

func TestMetricKindForLog(t *testing.T) {
	cases := []struct {
		sub, action, want string
	}{
		{"CPU Usage High", "", "cpu"},
		{"Memory Low", "", "memory"},
		{"Max Session Alloc", "", "session"},
		{"Session Threshold Exceeded", "", "session"},
		{"Pckt Dropped", "Pckt Dropped", "drop"},
		{"", "Conn Dropped", "drop"},
		{"Session Start", "Accepted", ""}, // ordinary traffic, not a metric
		{"Config change", "", ""},
	}
	for _, c := range cases {
		if got := metricKindForLog(&DecodedLog{Subcategory: c.sub, Action: c.action}); got != c.want {
			t.Errorf("sub=%q action=%q: got %q, want %q", c.sub, c.action, got, c.want)
		}
	}
}
