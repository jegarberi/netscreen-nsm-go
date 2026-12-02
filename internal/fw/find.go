package fw

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"juniper/internal/screenos"
)

var protoNum = map[string]int{"tcp": 6, "udp": 17, "icmp": 1, "gre": 47}

func parseNet(s string) (netip.Prefix, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return netip.Prefix{}, false
	}
	s = f[0]
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func nameZoneKey(zone, name string) string {
	return strings.ToLower(zone) + "\x00" + strings.ToLower(name)
}

// addrMatch reports whether a policy address (objName in zone) matches a filter.
// A substring of the object name matches; an "Any" address matches any IP/CIDR
// filter; otherwise the object's network (looked up by zone+name, then by name)
// must overlap the filter network. byZoneName may be nil.
func addrMatch(objName, zone, filt string, byZoneName, byName map[string]netip.Prefix) bool {
	if filt == "" {
		return true
	}
	if strings.Contains(strings.ToLower(objName), strings.ToLower(filt)) {
		return true
	}
	want, ok := parseNet(filt)
	if !ok {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(objName), "any") {
		return true // "Any" covers every address
	}
	have, ok := byZoneName[nameZoneKey(zone, objName)]
	if !ok {
		have, ok = byName[strings.ToLower(objName)]
	}
	if !ok {
		return false
	}
	return have.Overlaps(want)
}

var portSpecRe = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)
var protoPortRe = regexp.MustCompile(`^(tcp|udp|icmp|gre)/(.+)$`)

// portSpec parses a port filter. ok is false for a bare service name.
func portSpec(spec string) (proto, lo, hi int, ok bool) {
	s := strings.ToLower(strings.TrimSpace(spec))
	proto = -1
	if m := protoPortRe.FindStringSubmatch(s); m != nil {
		proto = protoNum[m[1]]
		s = m[2]
	}
	if m := portSpecRe.FindStringSubmatch(s); m != nil {
		lo, _ = strconv.Atoi(m[1])
		hi = lo
		if m[2] != "" {
			hi, _ = strconv.Atoi(m[2])
		}
		return proto, lo, hi, true
	}
	return 0, 0, 0, false
}

// matchingServices returns the service names matching a port filter, or ok=false
// if the spec is a service name.
func matchingServices(svcs []screenos.Service, spec string) (map[string]bool, bool) {
	proto, lo, hi, ok := portSpec(spec)
	if !ok {
		return nil, false
	}
	out := map[string]bool{}
	for _, s := range svcs {
		if s.Lo == nil {
			continue
		}
		if proto >= 0 && s.Proto != strconv.Itoa(proto) {
			continue
		}
		if *s.Lo <= hi && lo <= *s.Hi {
			out[strings.ToLower(s.Name)] = true
		}
	}
	return out, true
}

// Find returns the policies matching every given filter (src, dst, port). At
// least one filter is required.
func Find(pols []screenos.Policy, svcs []screenos.Service, addrs []screenos.Address, src, dst, port string) ([]screenos.Policy, error) {
	if strings.TrimSpace(src) == "" && strings.TrimSpace(dst) == "" && strings.TrimSpace(port) == "" {
		return nil, verr("give at least one filter: src, dst or port")
	}
	byZoneName := map[string]netip.Prefix{} // keyed by (zone, name): no cross-zone collisions
	byName := map[string]netip.Prefix{}     // name-only fallback (first wins)
	for _, a := range addrs {
		if a.Address == "" {
			continue
		}
		if p, ok := parseNet(a.Address); ok {
			byZoneName[nameZoneKey(a.Zone, a.Name)] = p
			if _, exists := byName[strings.ToLower(a.Name)]; !exists {
				byName[strings.ToLower(a.Name)] = p
			}
		}
	}
	var svcOK map[string]bool
	svcIsName := false
	if strings.TrimSpace(port) != "" {
		m, ok := matchingServices(svcs, port)
		if ok {
			svcOK = m
		} else {
			svcIsName = true
		}
	}
	var out []screenos.Policy
	for _, p := range pols {
		anyAddr := func(names []string, zone, filt string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return addrMatch(n, zone, filt, byZoneName, byName) })
		}
		if s := strings.TrimSpace(src); s != "" && !anyAddr(p.SrcList(), p.From, s) {
			continue
		}
		if d := strings.TrimSpace(dst); d != "" && !anyAddr(p.DstList(), p.To, d) {
			continue
		}
		if pt := strings.TrimSpace(port); pt != "" && !slices.ContainsFunc(p.ServiceList(), func(svc string) bool {
			name := strings.ToLower(svc)
			if svcIsName {
				return name == strings.ToLower(pt) || name == "any"
			}
			return name == "any" || svcOK[name]
		}) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// IDsText joins policy IDs with ", ".
func IDsText(pols []screenos.Policy) string {
	ids := make([]string, len(pols))
	for i, p := range pols {
		ids[i] = strconv.Itoa(p.ID)
	}
	return strings.Join(ids, ", ")
}
