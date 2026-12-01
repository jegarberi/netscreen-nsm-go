package web

import "testing"

func TestNSMMatchesFirewall(t *testing.T) {
	paired := pairedNSMRow{IP: "192.168.1.1", Serial: "0129022007000032"}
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
		{"empty ip never matches", "", "", pairedNSMRow{}, false},
	}
	for _, c := range cases {
		if got := nsmMatchesFirewall(c.host, c.serial, c.d); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
