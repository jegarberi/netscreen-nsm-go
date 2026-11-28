package fw

import (
	"net/netip"
	"testing"

	"juniper/internal/screenos"
)

// 1.4: prefixToMask must not panic on out-of-range bit lengths.
func TestPrefixToMaskGuard(t *testing.T) {
	cases := map[int]string{24: "255.255.255.0", 0: "0.0.0.0", 32: "255.255.255.255", -1: "", 33: ""}
	for bits, want := range cases {
		if got := prefixToMask(bits); got != want {
			t.Errorf("prefixToMask(%d)=%q want %q", bits, got, want)
		}
	}
}

// 1.4: a non-IPv4 interface yields a ValidationError, not a panic.
func TestExpandPlaceholderNonIPv4(t *testing.T) {
	ifaces := []screenos.Interface{{Name: "eth1", Zone: "Trust", IP: "2001:db8::1/64"}}
	if _, err := expandPlaceholders(Fields{"ip": "{ip:eth1}"}, ifaces, "h"); err == nil {
		t.Fatal("expected a validation error for a non-IPv4 interface")
	}
}

// 1.6: parseNet must not panic on empty/whitespace input.
func TestParseNetEmpty(t *testing.T) {
	for _, s := range []string{"", "   ", "\t "} {
		if _, ok := parseNet(s); ok {
			t.Errorf("parseNet(%q) should be false", s)
		}
	}
	if p, ok := parseNet("10.0.0.0/8"); !ok || p.Bits() != 8 {
		t.Errorf("parseNet(cidr) failed")
	}
}

// 1.6: "Any" matches any IP/CIDR filter; address nets are keyed by (zone,name).
func TestAddrMatchAnyAndZone(t *testing.T) {
	if !addrMatch("Any", "Trust", "10.1.1.5", nil, nil) {
		t.Error(`"Any" should match an IP filter`)
	}
	byZN := map[string]netip.Prefix{
		nameZoneKey("Trust", "web"): netip.MustParsePrefix("10.1.1.0/24"),
		nameZoneKey("DMZ", "web"):   netip.MustParsePrefix("192.168.9.0/24"),
	}
	byN := map[string]netip.Prefix{"web": netip.MustParsePrefix("10.1.1.0/24")}
	if !addrMatch("web", "Trust", "10.1.1.9", byZN, byN) {
		t.Error("Trust/web should match 10.1.1.9")
	}
	if addrMatch("web", "Trust", "192.168.9.9", byZN, byN) {
		t.Error("Trust/web must NOT match the DMZ net (no cross-zone collision)")
	}
	if !addrMatch("web", "DMZ", "192.168.9.9", byZN, byN) {
		t.Error("DMZ/web should match 192.168.9.9")
	}
}

// 1.1: SetPlanMessage keeps the plan preview; SetMessage clears it.
func TestSetPlanMessageKeepsPlan(t *testing.T) {
	reg := NewRegistry()
	reg.Restore("h", "u", "pw", "connected", "prod", "ver")
	o := NewOps(reg, nil)
	if _, err := o.MakePlanItems("lbl", []PlanItem{{Host: "h", Commands: []string{"get system"}}}, false); err != nil {
		t.Fatal(err)
	}
	o.SetPlanMessage("summary")
	if _, msg, plan, _ := o.Snapshot(); plan == nil || msg != "summary" {
		t.Fatalf("SetPlanMessage should keep the plan: plan=%v msg=%q", plan != nil, msg)
	}
	o.SetMessage("x")
	if _, _, plan, _ := o.Snapshot(); plan != nil {
		t.Fatal("SetMessage should clear the plan")
	}
}

// 1.5: a backup is retrievable by its SQLite row ID (no in-memory map).
func TestSaveBackupRoundTrip(t *testing.T) {
	d, err := OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	id := d.SaveBackup("h", nil, "set a\nset b\n")
	if id == 0 {
		t.Fatal("SaveBackup returned no id")
	}
	host, cfg, _, ok := d.BackupConfig(id)
	if !ok || host != "h" || cfg != "set a\nset b\n" {
		t.Fatalf("round-trip: ok=%v host=%q cfg=%q", ok, host, cfg)
	}
}
