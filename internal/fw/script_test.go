package fw

import (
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
		"foreach id in $x",   // missing end
		"if $x",              // missing end
		"end",                // stray end
		"else",               // stray else
		"if 123\nend",        // condition not a $var
		"foreach id $x\nend", // missing 'in $'
	} {
		if _, err := parseScript(s); err == nil {
			t.Errorf("parseScript(%q) = nil, want error", s)
		}
	}
}
