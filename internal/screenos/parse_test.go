package screenos

import (
	"reflect"
	"testing"
)

func TestParseInterfaces(t *testing.T) {
	rows := ParseInterfaces("eth1  192.168.1.1/24  Trust  0017.cbf3.27a2  1  U\neth2  0.0.0.0/0  DMZ  0017.cbf3.27a7  -  D\n")
	if len(rows) != 2 || rows[0].Zone != "Trust" || rows[1].State != "D" {
		t.Fatalf("got %+v", rows)
	}
}

func TestParsePolicies(t *testing.T) {
	rows := ParsePolicies("   1  Trust  Untrust  Any  Any  ANY  Permit enabled -----X\n  99  Trust  Untrust  Any  Any  HTTP  Permit disabl~ -----X\nnot a policy line\n")
	if len(rows) != 2 || rows[0].ID != 1 || rows[0].Action != "Permit" || rows[0].State != "enabled" {
		t.Fatalf("got %+v", rows)
	}
	if rows[1].ID != 99 || rows[1].State != "disabled" {
		t.Fatalf("expected truncated disabl~ normalized to disabled, got %+v", rows[1])
	}
}

func TestParseAddressesIncludesIndentedLines(t *testing.T) {
	text := "Trust Addresses:\nName                 Address/Prefix-length           Flag  Comments\n" +
		"Any                  0.0.0.0/0                       0202  All Addr\n" +
		"Global Addresses:\n             Any                  0.0.0.0/0                       0202  All Addr\n"
	rows := ParseAddresses(text)
	if len(rows) != 2 || rows[1].Zone != "Global" || rows[0].Name != "Any" || rows[0].Comment != "All Addr" {
		t.Fatalf("got %+v", rows)
	}
}

func TestParseServicesNamesWithSpacesAndRPC(t *testing.T) {
	text := "Individual Services:\nName    Proto Port Group\n" +
		"ANY          0     0/65535 other\n" +
		"HTTP         6          80 in\n" +
		"ICMP Dest Unreachable   1   0/65535 other\n" +
		"MS-AD-BR                   RPC           - other\n" +
		"AOL          6   5190/5194 remote\n" +
		"Service Groups :\nMS-AD 4\n"
	rows := ParseServices(text)
	if len(rows) != 5 || rows[2].Name != "ICMP Dest Unreachable" || rows[3].Proto != "RPC" || rows[3].Lo != nil {
		t.Fatalf("got %+v", rows)
	}
	if *rows[4].Lo != 5190 || *rows[4].Hi != 5194 {
		t.Fatalf("range wrong: %+v", rows[4])
	}
}

func TestParseGroupsAndCustomServicesFromConfig(t *testing.T) {
	cfg := `
set address "Trust" "web-01" 10.1.0.10 255.255.255.255 "primary web"
set service "TCP-8080" protocol tcp src-port 0-65535 dst-port 8080-8080
set service "MY-ICMP" protocol icmp
set group address "Trust" "Web-Servers"
set group address "Trust" "Web-Servers" comment "all web nodes"
set group address "Trust" "Web-Servers" add "web-01"
set group address "Trust" "Web-Servers" add "web-02"
set group address "DMZ" "Edge"
set group address "DMZ" "Edge" add "edge-1"
set group service "Web-Ports"
set group service "Web-Ports" comment "http + alt"
set group service "Web-Ports" add "HTTP"
set group service "Web-Ports" add "TCP-8080"
`
	ags := ParseAddressGroupsFromConfig(cfg)
	wantAG := []AddressGroup{
		{Zone: "Trust", Name: "Web-Servers", Comment: "all web nodes", Members: []string{"web-01", "web-02"}},
		{Zone: "DMZ", Name: "Edge", Members: []string{"edge-1"}},
	}
	if !reflect.DeepEqual(ags, wantAG) {
		t.Fatalf("ParseAddressGroupsFromConfig\n got: %#v\nwant: %#v", ags, wantAG)
	}

	sgs := ParseServiceGroupsFromConfig(cfg)
	wantSG := []ServiceGroup{
		{Name: "Web-Ports", Comment: "http + alt", Members: []string{"HTTP", "TCP-8080"}, Custom: true},
	}
	if !reflect.DeepEqual(sgs, wantSG) {
		t.Fatalf("ParseServiceGroupsFromConfig\n got: %#v\nwant: %#v", sgs, wantSG)
	}

	custom := ParseCustomServiceNamesFromConfig(cfg)
	if !custom["TCP-8080"] || !custom["MY-ICMP"] || custom["HTTP"] {
		t.Fatalf("ParseCustomServiceNamesFromConfig = %#v", custom)
	}
}

func TestScreenOSObjectAndPolicyBuilders(t *testing.T) {
	if got := AddAddressWithComment("Trust", "srv-1", "10.0.0.5", "255.255.255.255", "app server"); !reflect.DeepEqual(got, []string{`set address "Trust" "srv-1" 10.0.0.5 255.255.255.255 "app server"`}) {
		t.Fatalf("AddAddressWithComment = %#v", got)
	}
	if got := AddService("TCP-8443", "tcp", "", "8443-8443"); !reflect.DeepEqual(got, []string{`set service "TCP-8443" protocol tcp src-port 0-65535 dst-port 8443-8443`}) {
		t.Fatalf("AddService tcp = %#v", got)
	}
	if got := AddService("PROTO-GRE", "47", "", ""); !reflect.DeepEqual(got, []string{`set service "PROTO-GRE" protocol 47`}) {
		t.Fatalf("AddService numeric = %#v", got)
	}
	if got := AddAddressGroup("Trust", "G1", []string{"a1", "a2"}, "desc"); !reflect.DeepEqual(got, []string{
		`set group address "Trust" "G1"`,
		`set group address "Trust" "G1" comment "desc"`,
		`set group address "Trust" "G1" add "a1"`,
		`set group address "Trust" "G1" add "a2"`,
	}) {
		t.Fatalf("AddAddressGroup = %#v", got)
	}
	if got := AddServiceGroup("SG1", []string{"HTTP", "HTTPS"}, ""); !reflect.DeepEqual(got, []string{
		`set group service "SG1"`,
		`set group service "SG1" add "HTTP"`,
		`set group service "SG1" add "HTTPS"`,
	}) {
		t.Fatalf("AddServiceGroup = %#v", got)
	}
	if got := AddPolicyFull(9, "My Rule", "Trust", "Untrust", "Web Pool", "Any", "HTTP", "Permit", true, false, true); !reflect.DeepEqual(got, []string{
		`set policy id 9 name "My Rule" from Trust to Untrust "Web Pool" Any HTTP permit log`,
		`set policy id 9 disable`,
	}) {
		t.Fatalf("AddPolicyFull = %#v", got)
	}
	if got := SetPolicyEnabled(9, true); !reflect.DeepEqual(got, []string{`unset policy id 9 disable`}) {
		t.Fatalf("SetPolicyEnabled(true) = %#v", got)
	}
	if got := SetPolicyEnabled(9, false); !reflect.DeepEqual(got, []string{`set policy id 9 disable`}) {
		t.Fatalf("SetPolicyEnabled(false) = %#v", got)
	}
}
