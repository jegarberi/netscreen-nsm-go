package fw

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"juniper/internal/screenos"
)

// PolicyDetail is the per-policy attributes that matter for recreation.
type PolicyDetail struct {
	Status, NAT, WebFilter, Shaping, Scheduler string
	Log                                        bool
	VPNPolicies                                int
}

var (
	reStatus    = regexp.MustCompile(`status "(\w+)"`)
	reLog       = regexp.MustCompile(`log (yes|no)\b`)
	reNAT       = regexp.MustCompile(`nat (on|off)`)
	reWebFilter = regexp.MustCompile(`Web filtering\s*:\s*(\w+)`)
	reShaping   = regexp.MustCompile(`traffic shapping (\w+)`)
	reScheduler = regexp.MustCompile(`scheduler ([^,\s]+)`)
	reVPNPol    = regexp.MustCompile(`Policies on this vpn tunnel: (\d+)`)
)

func m1(re *regexp.Regexp, text, dflt string) string {
	if m := re.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return dflt
}

// ParsePolicyDetail parses 'get policy id N' output.
func ParsePolicyDetail(text string) PolicyDetail {
	d := PolicyDetail{
		Status:    strings.ToLower(m1(reStatus, text, "unknown")),
		NAT:       m1(reNAT, text, "unknown"),
		WebFilter: m1(reWebFilter, text, "unknown"),
		Shaping:   m1(reShaping, text, "unknown"),
		Scheduler: m1(reScheduler, text, "unknown"),
	}
	d.Log = m1(reLog, text, "no") == "yes"
	if m := reVPNPol.FindStringSubmatch(text); m != nil {
		d.VPNPolicies, _ = strconv.Atoi(m[1])
	}
	return d
}

// Blockers lists reasons a rule cannot be recreated exactly.
func Blockers(d PolicyDetail) []string {
	var why []string
	if d.Status != "enabled" {
		why = append(why, "disabled")
	}
	if d.NAT != "off" && d.NAT != "unknown" {
		why = append(why, "NAT on")
	}
	if d.WebFilter != "disabled" && d.WebFilter != "unknown" {
		why = append(why, "web filtering on")
	}
	if d.Shaping != "off" && d.Shaping != "unknown" {
		why = append(why, "traffic shaping on")
	}
	if d.Scheduler != "n/a" && d.Scheduler != "unknown" {
		why = append(why, "scheduler "+d.Scheduler)
	}
	if d.VPNPolicies > 0 {
		why = append(why, "VPN tunnel policy")
	}
	return why
}

// LocalNames returns the device-local address names and literal networks:
// interface IPs/subnets, and address objects inside them.
func LocalNames(ifaces []screenos.Interface, addrs []screenos.Address) map[string]bool {
	var nets []netip.Prefix
	for _, i := range ifaces {
		if i.IP != "0.0.0.0/0" && i.IP != "" {
			if p, err := netip.ParsePrefix(i.IP); err == nil {
				nets = append(nets, p.Masked())
			}
		}
	}
	local := map[string]bool{}
	for _, n := range nets {
		local[strings.ToLower(n.String())] = true
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.Address)
		if err != nil {
			if addr, e2 := netip.ParseAddr(a.Address); e2 == nil {
				p = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
		}
		p = p.Masked()
		for _, n := range nets {
			if n.Overlaps(p) && n.Bits() <= p.Bits() {
				local[strings.ToLower(a.Name)] = true
				local[strings.ToLower(p.String())] = true
				break
			}
		}
	}
	return local
}

func isLocal(p screenos.Policy, local map[string]bool) bool {
	isLoc := func(n string) bool { return local[strings.ToLower(strings.TrimSpace(n))] }
	return slices.ContainsFunc(p.SrcList(), isLoc) || slices.ContainsFunc(p.DstList(), isLoc)
}

// DeviceAlign is the per-device input to the aligner.
type DeviceAlign struct {
	Policies []screenos.Policy
	Details  map[int]PolicyDetail
	Local    map[string]bool
}

// AlignResult is the planner output.
type AlignResult struct {
	Groups  []AlignGroup
	Moves   map[string][]string
	Skipped []AlignSkip
	Local   []AlignLocalSkip
	Notes   []string
}

type AlignGroup struct {
	Rule   [6]string
	Target int
	IDs    map[string]int
}
type AlignSkip struct {
	Rule    [6]string
	Devices map[string][]string
}
type AlignLocalSkip struct {
	Host string
	ID   int
	Rule [6]string
}

// PlanAlignment is the pure planner: assign each shared rule one ID across devices.
func PlanAlignment(devices map[string]DeviceAlign) AlignResult {
	usedAll := map[int]bool{}
	for _, dev := range devices {
		for _, p := range dev.Policies {
			usedAll[p.ID] = true
		}
	}
	localAny := map[string]bool{}
	for _, dev := range devices {
		for k := range dev.Local {
			localAny[k] = true
		}
	}
	where := map[[6]string]map[string]screenos.Policy{}
	var localSkipped []AlignLocalSkip
	var notes []string
	hosts := sortedKeys(devices)
	for _, host := range hosts {
		dev := devices[host]
		seen := map[[6]string]screenos.Policy{}
		for _, p := range dev.Policies {
			if isLocal(p, localAny) {
				localSkipped = append(localSkipped, AlignLocalSkip{Host: host, ID: p.ID, Rule: polKey(p)})
				continue
			}
			k := polKey(p)
			if _, dup := seen[k]; dup {
				notes = append(notes, fmt.Sprintf("ambiguous duplicate in %s: %v", host, k))
				continue
			}
			seen[k] = p
		}
		for k, p := range seen {
			if where[k] == nil {
				where[k] = map[string]screenos.Policy{}
			}
			where[k][host] = p
		}
	}
	moves := map[string][]string{}
	for h := range devices {
		moves[h] = nil
	}
	var groups []AlignGroup
	var skipped []AlignSkip
	claimed := map[int]bool{}
	// order rules by the lowest current ID, for stable targets
	type kv struct {
		key [6]string
		min int
	}
	var ordered []kv
	for k, present := range where {
		if len(present) < 2 {
			continue
		}
		mn := 1 << 30
		for _, p := range present {
			if p.ID < mn {
				mn = p.ID
			}
		}
		ordered = append(ordered, kv{k, mn})
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].min != ordered[j].min {
			return ordered[i].min < ordered[j].min
		}
		return keyLess(ordered[i].key, ordered[j].key) // stable tie-break on the rule key
	})
	for _, o := range ordered {
		present := where[o.key]
		ids := map[string]int{}
		for h, p := range present {
			ids[h] = p.ID
		}
		why := map[string][]string{}
		for h := range present {
			r := Blockers(devices[h].Details[ids[h]])
			if present[h].MultiMember() { // a move recreates it with one 'set policy' line
				r = append(r, "several source, destination or service objects")
			}
			if len(r) > 0 {
				why[h] = r
			}
		}
		if len(why) > 0 {
			skipped = append(skipped, AlignSkip{Rule: o.key, Devices: why})
			continue
		}
		target := 0
		same := true
		var first int
		i := 0
		for _, id := range ids {
			if i == 0 {
				first = id
			} else if id != first {
				same = false
			}
			i++
		}
		if same && !claimed[first] {
			target = first
		} else {
			target = 1
			for usedAll[target] || claimed[target] {
				target++
			}
		}
		claimed[target] = true
		usedAll[target] = true
		groups = append(groups, AlignGroup{Rule: o.key, Target: target, IDs: ids})
		for h, p := range present {
			if p.ID == target {
				continue
			}
			log := devices[h].Details[p.ID].Log
			moves[h] = append(moves[h],
				screenos.CreatePolicyAtID(target, p.From, p.To, p.Src, p.Dst, p.Service, p.Action, log)...)
			moves[h] = append(moves[h], screenos.DeletePolicy(p.ID)...)
		}
	}
	finalMoves := map[string][]string{}
	for h, c := range moves {
		if len(c) > 0 {
			finalMoves[h] = c
		}
	}
	return AlignResult{Groups: groups, Moves: finalMoves, Skipped: skipped, Local: localSkipped, Notes: notes}
}

// keyLess orders two rule keys lexicographically, element by element.
func keyLess(a, b [6]string) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ReadForAlign reads a device's policies, details and local names.
func (o *Ops) ReadForAlign(host string) (DeviceAlign, error) {
	e := o.reg.Get(host)
	if e == nil {
		return DeviceAlign{}, verr("not loaded: %s", host)
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return DeviceAlign{}, verr("%s: %s", host, truncate(err.Error(), 150))
	}
	defer fw.Close()
	pols, err := fw.Policies()
	if err != nil {
		return DeviceAlign{}, verr("%s: %s", host, truncate(err.Error(), 150))
	}
	ifaces, _ := fw.Interfaces()
	addrs, _ := fw.Addresses()
	details := map[int]PolicyDetail{}
	for _, p := range pols {
		out, _ := fw.Run(fmt.Sprintf("get policy id %d", p.ID))
		details[p.ID] = ParsePolicyDetail(out)
	}
	return DeviceAlign{Policies: pols, Details: details, Local: LocalNames(ifaces, addrs)}, nil
}

// PlanAlign reads the selected devices, plans the alignment, and stores a plan.
func (o *Ops) PlanAlign(hosts []string) (string, AlignResult, error) {
	if len(hosts) < 2 {
		return "", AlignResult{}, verr("select at least two firewalls")
	}
	devices := map[string]DeviceAlign{}
	for _, h := range hosts {
		d, err := o.ReadForAlign(h)
		if err != nil {
			return "", AlignResult{}, err
		}
		devices[h] = d
	}
	result := PlanAlignment(devices)
	if len(result.Moves) == 0 {
		return "", result, verr("policy IDs are already aligned (or nothing movable)")
	}
	var items []PlanItem
	for _, h := range sortedKeys(result.Moves) { // deterministic host order
		items = append(items, PlanItem{Host: h, Commands: result.Moves[h]})
	}
	id, err := o.MakePlanItems("Align policy IDs across firewalls", items, false)
	return id, result, err
}

// AlignSummary is the one-line result summary.
func AlignSummary(r AlignResult) string {
	return fmt.Sprintf("%d rule(s) aligned; %d device-local rule(s) skipped; %d rule(s) skipped (not recreatable exactly)",
		len(r.Groups), len(r.Local), len(r.Skipped))
}
