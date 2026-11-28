package fw

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"juniper/internal/screenos"
)

func TestBuildCommandsObjectsAddressesPolicies(t *testing.T) {
	cases := []struct {
		name   string
		action string
		fields Fields
		want   []string
	}{
		{
			name:   "address add cidr with comment",
			action: "address_add",
			fields: Fields{"zone": "Trust", "name": "web-01", "ip": "10.1.2.10/24", "comment": "prod web"},
			want:   []string{`set address "Trust" "web-01" 10.1.2.10 255.255.255.0 "prod web"`},
		},
		{
			name:   "address add ip + /prefix",
			action: "address_add",
			fields: Fields{"zone": "DMZ", "name": "host-1", "ip": "172.16.0.5", "mask": "/32"},
			want:   []string{`set address "DMZ" "host-1" 172.16.0.5 255.255.255.255`},
		},
		{
			name:   "address modify",
			action: "address_modify",
			fields: Fields{"zone": "Trust", "name": "web-01", "ip": "10.1.2.20", "mask": "255.255.255.255"},
			want: []string{
				`unset address "Trust" "web-01"`,
				`set address "Trust" "web-01" 10.1.2.20 255.255.255.255`,
			},
		},
		{
			name:   "service add tcp single port",
			action: "service_add",
			fields: Fields{"name": "TCP-8080", "proto": "TCP", "dst_port": "8080"},
			want:   []string{`set service "TCP-8080" protocol tcp src-port 0-65535 dst-port 8080-8080`},
		},
		{
			name:   "service modify udp range",
			action: "service_modify",
			fields: Fields{"name": "UDP-RTP", "proto": "udp", "src_port": "1024-65535", "dst_port": "10000/20000"},
			want: []string{
				`unset service "UDP-RTP"`,
				`set service "UDP-RTP" protocol udp src-port 1024-65535 dst-port 10000-20000`,
			},
		},
		{
			name:   "service add icmp",
			action: "service_add",
			fields: Fields{"name": "MY-ICMP", "proto": "icmp"},
			want:   []string{`set service "MY-ICMP" protocol icmp`},
		},
		{
			name:   "service delete",
			action: "service_delete",
			fields: Fields{"name": "TCP-8080"},
			want:   []string{`unset service "TCP-8080"`},
		},
		{
			name:   "addrgroup add with deduped members and comment",
			action: "addrgroup_add",
			fields: Fields{"zone": "Trust", "name": "Web-Pool", "members": "web-01, web-02\nweb-01", "comment": "web nodes"},
			want: []string{
				`set group address "Trust" "Web-Pool"`,
				`set group address "Trust" "Web-Pool" comment "web nodes"`,
				`set group address "Trust" "Web-Pool" add "web-01"`,
				`set group address "Trust" "Web-Pool" add "web-02"`,
			},
		},
		{
			name:   "addrgroup modify",
			action: "addrgroup_modify",
			fields: Fields{"zone": "Trust", "name": "Web-Pool", "members": "web-03"},
			want: []string{
				`unset group address "Trust" "Web-Pool"`,
				`set group address "Trust" "Web-Pool"`,
				`set group address "Trust" "Web-Pool" add "web-03"`,
			},
		},
		{
			name:   "addrgroup delete",
			action: "addrgroup_delete",
			fields: Fields{"zone": "Trust", "name": "Web-Pool"},
			want:   []string{`unset group address "Trust" "Web-Pool"`},
		},
		{
			name:   "svcgroup add",
			action: "svcgroup_add",
			fields: Fields{"name": "Web-Ports", "members": "HTTP, HTTPS, TCP-8080", "comment": "web"},
			want: []string{
				`set group service "Web-Ports"`,
				`set group service "Web-Ports" comment "web"`,
				`set group service "Web-Ports" add "HTTP"`,
				`set group service "Web-Ports" add "HTTPS"`,
				`set group service "Web-Ports" add "TCP-8080"`,
			},
		},
		{
			name:   "svcgroup modify",
			action: "svcgroup_modify",
			fields: Fields{"name": "Web-Ports", "members": "HTTPS"},
			want: []string{
				`unset group service "Web-Ports"`,
				`set group service "Web-Ports"`,
				`set group service "Web-Ports" add "HTTPS"`,
			},
		},
		{
			name:   "svcgroup delete",
			action: "svcgroup_delete",
			fields: Fields{"name": "Web-Ports"},
			want:   []string{`unset group service "Web-Ports"`},
		},
		{
			name:   "policy add top named logged",
			action: "policy_add",
			fields: Fields{
				"pol_name": "Allow Web", "from_zone": "Trust", "to_zone": "Untrust",
				"src": "Web Pool", "dst": "Any", "service": "Web-Ports", "pol_action": "permit",
				"log": "1", "position": "top",
			},
			want: []string{`set policy top name "Allow Web" from Trust to Untrust "Web Pool" Any Web-Ports permit log`},
		},
		{
			name:   "policy add explicit ID disabled",
			action: "policy_add",
			fields: Fields{
				"policy_id": "55", "from_zone": "Trust", "to_zone": "DMZ",
				"src": "Any", "dst": "web-01", "service": "HTTP", "pol_action": "permit", "disabled": "1",
			},
			want: []string{
				`set policy id 55 from Trust to DMZ Any web-01 HTTP permit`,
				`set policy id 55 disable`,
			},
		},
		{
			name:   "policy modify preserves ID",
			action: "policy_modify",
			fields: Fields{
				"policy_id": "12", "pol_name": "Updated", "from_zone": "Trust", "to_zone": "Untrust",
				"src": "web-01", "dst": "Any", "service": "HTTPS", "pol_action": "permit", "log": "1",
			},
			want: []string{
				`unset policy id 12`,
				`set policy id 12 name "Updated" from Trust to Untrust web-01 Any HTTPS permit log`,
			},
		},
		{
			name:   "policy enable and disable",
			action: "policy_disable",
			fields: Fields{"policy_id": "7"},
			want:   []string{`set policy id 7 disable`},
		},
		{
			name:   "policy enable",
			action: "policy_enable",
			fields: Fields{"policy_id": "7"},
			want:   []string{`unset policy id 7 disable`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildCommands(tc.action, tc.fields)
			if err != nil {
				t.Fatalf("BuildCommands(%s) unexpected error: %v", tc.action, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("BuildCommands(%s)\n got: %#v\nwant: %#v", tc.action, got, tc.want)
			}
		})
	}
}

func TestBuildCommandsValidationErrors(t *testing.T) {
	bad := []struct {
		action string
		fields Fields
		want   string
	}{
		{"address_add", Fields{"zone": "Trust", "name": "a", "ip": "not-an-ip"}, "IPv4"},
		{"address_add", Fields{"zone": "Trust", "name": "a", "ip": "10.0.0.1"}, "mask"},
		{"service_add", Fields{"name": "s", "proto": "bogus"}, "protocol"},
		{"service_add", Fields{"name": "s", "proto": "tcp", "dst_port": "9000-8000"}, "port"},
		{"service_add", Fields{"name": "s", "proto": "tcp", "dst_port": "70000"}, "port"},
		{"policy_add", Fields{"from_zone": "Trust", "to_zone": "Untrust", "src": "Any", "dst": "Any", "service": "ANY", "pol_action": "permit", "disabled": "1"}, "policy ID"},
		{"policy_modify", Fields{"policy_id": "0", "from_zone": "Trust", "to_zone": "Untrust", "src": "Any", "dst": "Any", "service": "ANY", "pol_action": "permit"}, "positive"},
	}
	for _, tc := range bad {
		if _, err := BuildCommands(tc.action, tc.fields); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("BuildCommands(%s, %v) err=%v, want substring %q", tc.action, tc.fields, err, tc.want)
		}
	}
}

func TestOpsStagingLifecycle(t *testing.T) {
	reg := NewRegistry()
	reg.Restore("192.168.1.1", "netscreen", "netscreen", "connected", "NS5GT", "5.4.0r3a.0")
	ops := NewOps(reg, nil)

	// Reject unloaded host.
	if _, err := ops.StageAction("10.9.9.9", "address_add", Fields{"zone": "Trust", "name": "a", "ip": "10.0.0.1/32"}); err == nil {
		t.Fatal("expected error for unloaded firewall")
	}
	// Reject CLI injection via double quote or newline in normal fields.
	if _, err := ops.StageAction("192.168.1.1", "address_add", Fields{"zone": "Trust", "name": `bad"name`, "ip": "10.0.0.1/32"}); err == nil {
		t.Fatal("expected error for double quote in name")
	}
	if _, err := ops.StageAction("192.168.1.1", "address_add", Fields{"zone": "Trust", "name": "bad\nset admin", "ip": "10.0.0.1/32"}); err == nil {
		t.Fatal("expected error for newline in name")
	}

	// Stage address, group (newline-separated members allowed), and policy.
	c1, err := ops.StageAction("192.168.1.1", "address_add", Fields{"zone": "Trust", "name": "app-1", "ip": "10.10.0.1/32"})
	if err != nil {
		t.Fatalf("StageAction address: %v", err)
	}
	c2, err := ops.StageAction("192.168.1.1", "addrgroup_add", Fields{"zone": "Trust", "name": "App-Group", "members": "app-1\nAny"})
	if err != nil {
		t.Fatalf("StageAction addrgroup: %v", err)
	}
	c3, err := ops.StageAction("192.168.1.1", "policy_add", Fields{
		"from_zone": "Trust", "to_zone": "Untrust", "src": "App-Group", "dst": "Any", "service": "HTTPS", "pol_action": "permit",
	})
	if err != nil {
		t.Fatalf("StageAction policy: %v", err)
	}

	got := ops.StagedChanges("192.168.1.1")
	if len(got) != 3 || got[0].ID != c1.ID || got[1].ID != c2.ID || got[2].ID != c3.ID {
		t.Fatalf("unexpected staged list: %+v", got)
	}

	ops.RemoveStagedChange("192.168.1.1", c2.ID)
	got = ops.StagedChanges("192.168.1.1")
	if len(got) != 2 || got[0].ID != c1.ID || got[1].ID != c3.ID {
		t.Fatalf("after remove: %+v", got)
	}

	ops.ClearStagedChanges("192.168.1.1")
	if len(ops.StagedChanges("192.168.1.1")) != 0 {
		t.Fatal("expected empty queue after clear")
	}

	// PushStaged on empty queue returns validation error.
	if _, err := ops.PushStaged(nil, "192.168.1.1", false); err == nil {
		t.Fatal("expected error pushing empty queue")
	}
}

// TestLiveManageCRUD runs an end-to-end Create -> Modify -> Delete push against
// a real ScreenOS device when NSM_LIVE_HOST is set (without saving to flash),
// cleaning up all temporary objects afterward.
func TestLiveManageCRUD(t *testing.T) {
	host := os.Getenv("NSM_LIVE_HOST")
	if host == "" {
		t.Skip("set NSM_LIVE_HOST to run live firewall CRUD test")
	}
	user := os.Getenv("NSM_LIVE_USER")
	if user == "" {
		user = "netscreen"
	}
	pass := os.Getenv("NSM_LIVE_PASS")
	if pass == "" {
		pass = "netscreen"
	}

	reg := NewRegistry()
	reg.Restore(host, user, pass, "connected", "", "")
	ops := NewOps(reg, nil)

	t.Cleanup(func() {
		f, err := screenos.Open(host, user, pass, 22)
		if err != nil {
			return
		}
		defer f.Close()
		for _, cmd := range []string{
			`unset policy id 99`,
			`unset group address "Trust" "NSM-TEST-AG"`,
			`unset group service "NSM-TEST-SG"`,
			`unset service "NSM-TEST-TCP"`,
			`unset address "Trust" "nsm-test-addr"`,
		} {
			_, _ = f.Run(cmd)
		}
	})

	readBack := func() *DeviceData {
		t.Helper()
		d, err := ops.ReadAll(host)
		if err != nil {
			t.Fatalf("ops.ReadAll: %v", err)
		}
		return d
	}

	// 1. Create address, custom service, address group, service group, and policy #99.
	for _, step := range []struct {
		action string
		fields Fields
	}{
		{"address_add", Fields{"zone": "Trust", "name": "nsm-test-addr", "ip": "10.99.99.10/32", "comment": "nsm crud test"}},
		{"service_add", Fields{"name": "NSM-TEST-TCP", "proto": "tcp", "src_port": "0-65535", "dst_port": "18080"}},
		{"addrgroup_add", Fields{"zone": "Trust", "name": "NSM-TEST-AG", "members": "nsm-test-addr", "comment": "test ag"}},
		{"svcgroup_add", Fields{"name": "NSM-TEST-SG", "members": "HTTP, NSM-TEST-TCP", "comment": "test sg"}},
		{"policy_add", Fields{
			"policy_id": "99", "pol_name": "nsm-test-pol",
			"from_zone": "Trust", "to_zone": "Untrust",
			"src": "NSM-TEST-AG", "dst": "Any", "service": "NSM-TEST-SG",
			"pol_action": "permit", "log": "1",
		}},
	} {
		if _, err := ops.StageAction(host, step.action, step.fields); err != nil {
			t.Fatalf("stage %s: %v", step.action, err)
		}
	}
	res, err := ops.PushStaged(nil, host, false)
	if err != nil || !res.OK {
		t.Fatalf("push create batch: err=%v res=%+v", err, res)
	}
	t.Logf("create batch output: %q", res.Output)

	d := readBack()
	var foundAddr, foundSvc, foundAG, foundSG, foundPol bool
	for _, a := range d.Addresses {
		if a.Zone == "Trust" && a.Name == "nsm-test-addr" && a.Address == "10.99.99.10/32" {
			foundAddr = true
		}
	}
	for _, s := range d.Services {
		if s.Name == "NSM-TEST-TCP" && s.Custom && s.Lo != nil && *s.Lo == 18080 {
			foundSvc = true
		}
	}
	for _, g := range d.AddressGroups {
		if g.Zone == "Trust" && g.Name == "NSM-TEST-AG" && len(g.Members) == 1 && g.Members[0] == "nsm-test-addr" {
			foundAG = true
		}
	}
	for _, g := range d.ServiceGroups {
		if g.Name == "NSM-TEST-SG" && len(g.Members) == 2 {
			foundSG = true
		}
	}
	for _, p := range d.Policies {
		if p.ID == 99 && p.Src == "NSM-TEST-AG" && p.Service == "NSM-TEST-SG" && p.State == "enabled" {
			foundPol = true
		}
	}
	if !foundAddr || !foundSvc || !foundAG || !foundSG || !foundPol {
		t.Fatalf("create readback mismatch: addr=%v svc=%v ag=%v sg=%v pol=%v", foundAddr, foundSvc, foundAG, foundSG, foundPol)
	}

	// 2. Disable policy #99, verify disabled state.
	if _, err := ops.StageAction(host, "policy_disable", Fields{"policy_id": "99"}); err != nil {
		t.Fatalf("stage policy_disable: %v", err)
	}
	if res, err := ops.PushStaged(nil, host, false); err != nil || !res.OK {
		t.Fatalf("push policy_disable: err=%v res=%+v", err, res)
	}
	d = readBack()
	disabledOK := false
	for _, p := range d.Policies {
		if p.ID == 99 && p.State == "disabled" {
			disabledOK = true
		}
	}
	if !disabledOK {
		t.Fatal("policy #99 was not disabled on device")
	}

	// 3. Modify policy #99 (preserving ID) + modify groups & custom service.
	for _, step := range []struct {
		action string
		fields Fields
	}{
		{"policy_modify", Fields{
			"policy_id": "99", "from_zone": "Trust", "to_zone": "Untrust",
			"src": "Any", "dst": "Any", "service": "HTTP", "pol_action": "deny",
		}},
		{"addrgroup_modify", Fields{"zone": "Trust", "name": "NSM-TEST-AG", "members": "nsm-test-addr", "comment": "updated ag"}},
		{"svcgroup_modify", Fields{"name": "NSM-TEST-SG", "members": "HTTPS", "comment": "updated sg"}},
		{"service_modify", Fields{"name": "NSM-TEST-TCP", "proto": "tcp", "src_port": "0-65535", "dst_port": "18081"}},
	} {
		if _, err := ops.StageAction(host, step.action, step.fields); err != nil {
			t.Fatalf("stage %s: %v", step.action, err)
		}
	}
	if res, err := ops.PushStaged(nil, host, false); err != nil || !res.OK {
		t.Fatalf("push modify batch: err=%v res=%+v", err, res)
	}
	d = readBack()
	var modPolOK, modAGOK, modSGOK, modSvcOK bool
	for _, p := range d.Policies {
		if p.ID == 99 && strings.EqualFold(p.Action, "deny") && p.Service == "HTTP" && p.State == "enabled" {
			modPolOK = true
		}
	}
	for _, g := range d.AddressGroups {
		if g.Zone == "Trust" && g.Name == "NSM-TEST-AG" && g.Comment == "updated ag" {
			modAGOK = true
		}
	}
	for _, g := range d.ServiceGroups {
		if g.Name == "NSM-TEST-SG" && len(g.Members) == 1 && g.Members[0] == "HTTPS" && g.Comment == "updated sg" {
			modSGOK = true
		}
	}
	for _, s := range d.Services {
		if s.Name == "NSM-TEST-TCP" && s.Custom && s.Lo != nil && *s.Lo == 18081 {
			modSvcOK = true
		}
	}
	if !modPolOK || !modAGOK || !modSGOK || !modSvcOK {
		t.Fatalf("modify readback mismatch: pol=%v ag=%v sg=%v svc=%v", modPolOK, modAGOK, modSGOK, modSvcOK)
	}

	// 4. Delete policy & groups, modify address, then delete service & address.
	for _, step := range []struct {
		action string
		fields Fields
	}{
		{"policy_delete", Fields{"policy_id": "99"}},
		{"addrgroup_delete", Fields{"zone": "Trust", "name": "NSM-TEST-AG"}},
		{"svcgroup_delete", Fields{"name": "NSM-TEST-SG"}},
		{"service_delete", Fields{"name": "NSM-TEST-TCP"}},
		{"address_modify", Fields{"zone": "Trust", "name": "nsm-test-addr", "ip": "10.99.99.20/32", "comment": "updated addr"}},
		{"address_delete", Fields{"zone": "Trust", "name": "nsm-test-addr"}},
	} {
		if _, err := ops.StageAction(host, step.action, step.fields); err != nil {
			t.Fatalf("stage %s: %v", step.action, err)
		}
	}
	if res, err := ops.PushStaged(nil, host, false); err != nil || !res.OK {
		t.Fatalf("push delete batch: err=%v res=%+v", err, res)
	}

	// 5. Confirm zero leftovers remain on the live firewall.
	d = readBack()
	for _, a := range d.Addresses {
		if a.Name == "nsm-test-addr" {
			t.Fatalf("leftover address %+v", a)
		}
	}
	for _, s := range d.Services {
		if s.Name == "NSM-TEST-TCP" {
			t.Fatalf("leftover service %+v", s)
		}
	}
	for _, g := range d.AddressGroups {
		if g.Name == "NSM-TEST-AG" {
			t.Fatalf("leftover address group %+v", g)
		}
	}
	for _, g := range d.ServiceGroups {
		if g.Name == "NSM-TEST-SG" {
			t.Fatalf("leftover service group %+v", g)
		}
	}
	for _, p := range d.Policies {
		if p.ID == 99 {
			t.Fatalf("leftover policy %+v", p)
		}
	}
}
