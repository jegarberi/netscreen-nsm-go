package fw

import (
	"strings"
	"testing"

	"juniper/internal/screenos"
)

// Extra objects of a policy count everywhere a policy is matched or recreated.
func TestPolicyMembers(t *testing.T) {
	multi := screenos.Policy{ID: 1, From: "Trust", To: "Untrust", Src: "a", Dst: "Any", Service: "HTTP", Action: "Permit",
		Srcs: []string{"a", "b"}, Services: []string{"HTTP", "SSH"}}
	single := screenos.Policy{ID: 2, From: "Trust", To: "Untrust", Src: "a", Dst: "Any", Service: "HTTP", Action: "Permit"}
	reordered := multi
	reordered.ID, reordered.Srcs = 3, []string{"b", "a"}

	if got := FindDuplicates([]screenos.Policy{multi, single}); len(got) != 0 {
		t.Errorf("policies differing only in extra objects are not duplicates: %+v", got)
	}
	if got := FindDuplicates([]screenos.Policy{multi, reordered}); len(got) != 1 {
		t.Error("same objects in another order are duplicates")
	}
	if got := FindOverlaps([]screenos.Policy{multi, {ID: 4, From: "Trust", To: "Untrust", Src: "Any", Dst: "Any", Service: "HTTP", Action: "Permit"}}); len(got) != 0 {
		t.Errorf("overlaps are only judged for single-object policies: %+v", got)
	}
	for _, c := range []struct{ src, port string }{{"b", ""}, {"", "22"}, {"", "SSH"}} {
		if got, _ := Find([]screenos.Policy{multi}, []screenos.Service{{Name: "SSH", Proto: "6", Lo: ptr(22), Hi: ptr(22)}}, nil, c.src, "", c.port); len(got) != 1 {
			t.Errorf("find src=%q port=%q missed an extra object", c.src, c.port)
		}
	}
	if got, _ := MatchPolicies([]screenos.Policy{multi}, "", "", "", "ssh"); len(got) != 1 {
		t.Error("text match must see extra objects")
	}
	if !isLocal(multi, map[string]bool{"b": true}) {
		t.Error("an extra local source makes the rule local")
	}
	devs := map[string]DeviceAlign{}
	for _, h := range []string{"fw1", "fw2"} {
		p := multi
		if h == "fw2" {
			p.ID = 9
		}
		devs[h] = DeviceAlign{Policies: []screenos.Policy{p}, Details: map[int]PolicyDetail{p.ID: {Status: "enabled", NAT: "off", WebFilter: "disabled", Shaping: "off", Scheduler: "n/a"}}}
	}
	if res := PlanAlignment(devs); len(res.Moves) != 0 || len(res.Skipped) != 1 {
		t.Errorf("a multi-object rule must be skipped, not recreated: %+v", res)
	}
}

func ptr(n int) *int { return &n }

// Several objects are created in the policy's sub-context, and modify keeps them.
func TestPolicyCommandsWithMembers(t *testing.T) {
	f := Fields{"policy_id": "5", "from_zone": "Trust", "to_zone": "Untrust", "src": "lan, web pool", "dst": "Any",
		"service": "HTTP,HTTPS, SSH", "pol_action": "permit", "disabled": "1"}
	got, err := BuildCommands("policy_modify", f)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`unset policy id 5`,
		`set policy id 5 from Trust to Untrust lan Any HTTP permit`,
		`set policy id 5`, `set src-address "web pool"`, `set service "HTTPS"`, `set service "SSH"`, `exit`,
		`set policy id 5 disable`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("\n got: %q\nwant: %q", got, want)
	}
	f["policy_id"] = ""
	delete(f, "disabled")
	if _, err := BuildCommands("policy_add", f); err == nil {
		t.Error("several objects without an ID cannot be added to the right policy")
	}
	f["src"], f["service"] = "lan", "HTTP"
	if got, err := BuildCommands("policy_add", f); err != nil || len(got) != 1 {
		t.Errorf("a single-object policy is one command: %q %v", got, err)
	}
	f["src"] = " , "
	if _, err := BuildCommands("policy_add", f); err == nil {
		t.Error("an empty source must be refused")
	}
}
