package fw

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestScriptLoopsAndConditionals exercises if/else/foreach by pre-seeding the
// variables a find/get would produce, so no real firewall is needed (only
// find/get touch the device; run/echo/delete/if/foreach are pure).
func TestScriptLoopsAndConditionals(t *testing.T) {
	src := `
if $tel
  foreach id in $tel
    run set policy id $id disable
  end
  run save
else
  echo no telnet rules
end
if not $empty
  echo empty is falsy
end
if $cfg contains telnet
  run unset telnet
end`
	steps, err := parseScript(src)
	if err != nil {
		t.Fatal(err)
	}
	ex := &scriptExec{vars: map[string]scriptVar{
		"tel":   {ids: []int{3, 7}, list: true},
		"empty": {list: true}, // empty list is falsy
		"cfg":   {str: "set telnet port 23"},
	}}
	if err := ex.run(steps); err != nil {
		t.Fatal(err)
	}
	wantCmds := "set policy id 3 disable|set policy id 7 disable|save|unset telnet"
	if got := strings.Join(ex.commands, "|"); got != wantCmds {
		t.Errorf("commands = %q, want %q", got, wantCmds)
	}
	if got := strings.Join(ex.log, "|"); got != "empty is falsy" {
		t.Errorf("log = %q, want %q", got, "empty is falsy")
	}
}

func TestScriptBlockErrors(t *testing.T) {
	for _, s := range []string{
		"foreach id in $x",          // missing end
		"if $x",                     // missing end
		"end",                       // stray end
		"else",                      // stray else
		"if 123\nend",               // condition not a $var
		"foreach id $x\nend",        // missing 'in $'
		"let id = random_device_id(42)", // unexpected argument
	} {
		if _, err := parseScript(s); err == nil {
			t.Errorf("parseScript(%q) = nil, want error", s)
		}
	}
}

func TestScriptRandomDeviceID(t *testing.T) {
	src := `
let id1 = random_device_id()
let id2 = random_device_id
echo ${id1}
run set nsm init id ${id1}
run set nsm init id $id2
`
	steps, err := parseScript(src)
	if err != nil {
		t.Fatal(err)
	}
	if stepsNeedSSH(steps) {
		t.Fatal("pure random_device_id script should not require SSH during preview")
	}

	// Execute via Ops.PlanScript across 2 hosts without any live SSH server.
	reg := NewRegistry()
	reg.Restore("10.0.0.1", "u", "p", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.2", "u", "p", "connected", "NS5GT", "5.4")
	ops := NewOps(reg, nil)

	items, logs, err := ops.PlanScript(src, []string{"10.0.0.1", "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || len(logs) != 2 {
		t.Fatalf("items=%d logs=%d, want 2/2", len(items), len(logs))
	}

	seen := map[string]bool{}
	for _, it := range items {
		if len(it.Commands) != 2 {
			t.Fatalf("host %s commands = %v, want 2", it.Host, it.Commands)
		}
		for _, cmd := range it.Commands {
			id := strings.TrimPrefix(cmd, "set nsm init id ")
			if len(id) != 42 {
				t.Fatalf("device id %q len = %d, want 42", id, len(id))
			}
			if id != strings.ToLower(id) {
				t.Fatalf("device id %q is not lowercase hex", id)
			}
			raw, decErr := hex.DecodeString(id)
			if decErr != nil || len(raw) != 21 {
				t.Fatalf("device id %q invalid 21-byte hex: err=%v len=%d", id, decErr, len(raw))
			}
			if !strings.HasSuffix(id, "00") || raw[20] != 0x00 {
				t.Fatalf("device id %q last byte = %02x, want 00", id, raw[20])
			}
			if seen[id] {
				t.Fatalf("duplicate random device id generated: %q", id)
			}
			seen[id] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 unique random device IDs across 2 hosts x 2 calls, got %d", len(seen))
	}
}
