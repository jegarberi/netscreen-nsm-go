package fw

import (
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
