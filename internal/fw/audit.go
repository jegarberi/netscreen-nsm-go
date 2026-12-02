package fw

import (
	"sort"
	"strings"

	"juniper/internal/screenos"
)

func polKey(p screenos.Policy) [6]string {
	return [6]string{strings.ToLower(strings.TrimSpace(p.From)), strings.ToLower(strings.TrimSpace(p.To)),
		memberKey(p.SrcList()), memberKey(p.DstList()), memberKey(p.ServiceList()),
		strings.ToLower(strings.TrimSpace(p.Action))}
}

// memberKey is a policy's objects in a form that compares equal regardless of order.
func memberKey(names []string) string {
	k := make([]string, len(names))
	for i, n := range names {
		k[i] = strings.ToLower(strings.TrimSpace(n))
	}
	sort.Strings(k)
	return strings.Join(k, "\x00")
}

// FindDuplicates returns groups of exact-duplicate policies (2+), each sorted by ID.
func FindDuplicates(pols []screenos.Policy) [][]screenos.Policy {
	groups := map[[6]string][]screenos.Policy{}
	var order [][6]string
	for _, p := range pols {
		k := polKey(p)
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], p)
	}
	var out [][]screenos.Policy
	for _, k := range order {
		g := groups[k]
		if len(g) > 1 {
			sort.Slice(g, func(i, j int) bool { return g[i].ID < g[j].ID })
			out = append(out, g)
		}
	}
	return out
}

// Overlap is a specific policy covered by a broader (Any) one.
type Overlap struct {
	Specific, Covering screenos.Policy
}

func zspKey(p screenos.Policy) [4]string {
	return [4]string{strings.ToLower(p.From), strings.ToLower(p.To), strings.ToLower(p.Service), strings.ToLower(p.Action)}
}

// FindOverlaps returns (specific, covering) pairs with the same zones, service
// and action, where one side uses Any.
func FindOverlaps(pols []screenos.Policy) []Overlap {
	var pairs []Overlap
	for _, a := range pols {
		for _, b := range pols {
			if a.ID >= b.ID {
				continue
			}
			if a.MultiMember() || b.MultiMember() || zspKey(a) != zspKey(b) {
				continue
			}
			sa, da := strings.ToLower(a.Src), strings.ToLower(a.Dst)
			sb, db := strings.ToLower(b.Src), strings.ToLower(b.Dst)
			if sa == sb && da == db {
				continue
			}
			if (sa == "any" || da == "any") && (sb != "any" || db != "any") {
				if (sa == "any" || sa == sb) && (da == "any" || da == db) {
					pairs = append(pairs, Overlap{Specific: b, Covering: a})
					continue
				}
			}
			if (sb == "any" || db == "any") && (sa != "any" || da != "any") {
				if (sb == "any" || sb == sa) && (db == "any" || db == da) {
					pairs = append(pairs, Overlap{Specific: a, Covering: b})
				}
			}
		}
	}
	return pairs
}

// RemovalCommands deletes every duplicate except the lowest ID in each group.
func RemovalCommands(groups [][]screenos.Policy) []string {
	var cmds []string
	for _, g := range groups {
		for _, p := range g[1:] {
			cmds = append(cmds, screenos.DeletePolicy(p.ID)...)
		}
	}
	return cmds
}

// Audit holds the duplicate/overlap analysis for a device.
type Audit struct {
	Host       string
	Error      string
	Policies   int
	Duplicates [][]screenos.Policy
	Overlaps   []Overlap
	DeleteIDs  []int
}

// AuditPolicies analyzes a policy list (already read).
func AuditPolicies(host string, pols []screenos.Policy) Audit {
	dups := FindDuplicates(pols)
	var delIDs []int
	for _, g := range dups {
		for _, p := range g[1:] {
			delIDs = append(delIDs, p.ID)
		}
	}
	return Audit{Host: host, Policies: len(pols), Duplicates: dups, Overlaps: FindOverlaps(pols), DeleteIDs: delIDs}
}

// AuditDevice reads a device and analyzes it. Never returns an error; failures
// are in Audit.Error.
func (o *Ops) AuditDevice(host string) Audit {
	e := o.reg.Get(host)
	if e == nil {
		return Audit{Host: host, Error: "not loaded"}
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return Audit{Host: host, Error: truncate(err.Error(), 300)}
	}
	defer fw.Close()
	pols, perr := fw.Policies()
	if perr != nil {
		return Audit{Host: host, Error: truncate(perr.Error(), 300)}
	}
	return AuditPolicies(host, pols)
}

// PlanCleanup plans the removal of exact duplicates on one device.
func (o *Ops) PlanCleanup(host string) (string, []int, error) {
	res := o.AuditDevice(host)
	if res.Error != "" {
		return "", nil, verr("%s", res.Error)
	}
	if len(res.DeleteIDs) == 0 {
		return "", nil, verr("no exact duplicates to remove")
	}
	id, err := o.MakePlanItems("Remove duplicate policies (keep lowest ID)",
		[]PlanItem{{Host: host, Commands: RemovalCommands(res.Duplicates)}}, false)
	return id, res.DeleteIDs, err
}
