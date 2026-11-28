package screenos

import (
	"regexp"
	"strconv"
	"strings"
)

// Interface is one row of 'get interface'.
type Interface struct {
	Name, IP, Zone, MAC, VLAN, State string
}

// Policy is one row of 'get policy all'.
type Policy struct {
	ID                                         int
	From, To, Src, Dst, Service, Action, State string
}

// Address is one row of 'get address'.
type Address struct {
	Zone, Name, Address, Flag, Comment string
}

// Service is one row of 'get service'. Lo and Hi are nil for services without a port range (RPC).
type Service struct {
	Name   string
	Proto  string
	Lo     *int
	Hi     *int
	Custom bool
}

// AddressGroup is an address group parsed from 'get config'.
type AddressGroup struct {
	Zone    string   `json:"zone"`
	Name    string   `json:"name"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
}

// ServiceGroup is a service group parsed from 'get config' or 'get group service'.
type ServiceGroup struct {
	Name    string   `json:"name"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
	Custom  bool     `json:"custom"`
}

var (
	reInterface = regexp.MustCompile(`^(\S+)\s+(\S+/\d+)\s+(\S+)\s+([0-9a-fA-F.]{14})\s+(\S+)\s+([UD])\b`)
	rePolicy    = regexp.MustCompile(`^\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)`)
	reZone      = regexp.MustCompile(`^(\S+) Addresses:`)
	reAddress   = regexp.MustCompile(`^\s*(\S+(?: \S+)*)\s{2,}(\S+)\s+(\S+)\s*(.*)$`)
	reService   = regexp.MustCompile(`^\s*(.+?)\s+(\d+|RPC)\s+(\d+|-)(?:/(\d+))?\s+`)
)

// ParseInterfaces reads 'get interface'.
func ParseInterfaces(text string) []Interface {
	var rows []Interface
	for _, line := range strings.Split(text, "\n") {
		m := reInterface.FindStringSubmatch(line)
		if m != nil {
			rows = append(rows, Interface{Name: m[1], IP: m[2], Zone: m[3], MAC: m[4], VLAN: m[5], State: m[6]})
		}
	}
	return rows
}

// ParsePolicies reads 'get policy all'.
func ParsePolicies(text string) []Policy {
	var rows []Policy
	for _, line := range strings.Split(text, "\n") {
		m := rePolicy.FindStringSubmatch(line)
		if m != nil {
			id, _ := strconv.Atoi(m[1])
			state := m[8]
			if strings.HasPrefix(strings.ToLower(state), "disab") {
				state = "disabled"
			} else if strings.HasPrefix(strings.ToLower(state), "enab") {
				state = "enabled"
			}
			rows = append(rows, Policy{ID: id, From: m[2], To: m[3], Src: m[4], Dst: m[5],
				Service: m[6], Action: m[7], State: state})
		}
	}
	return rows
}

// ParseAddresses reads 'get address', which lists address book entries per zone.
func ParseAddresses(text string) []Address {
	var rows []Address
	zone := ""
	for _, line := range strings.Split(text, "\n") {
		if z := reZone.FindStringSubmatch(line); z != nil {
			zone = z[1]
			continue
		}
		if zone == "" || strings.HasPrefix(line, "Name") || strings.HasPrefix(line, "addr") {
			continue
		}
		if m := reAddress.FindStringSubmatch(line); m != nil {
			rows = append(rows, Address{Zone: zone, Name: strings.TrimSpace(m[1]), Address: m[2],
				Flag: m[3], Comment: strings.TrimSpace(m[4])})
		}
	}
	return rows
}

// ParseServices reads 'get service' up to the service groups section.
func ParseServices(text string) []Service {
	if i := strings.Index(text, "Service Groups"); i >= 0 {
		text = text[:i]
	}
	var rows []Service
	for _, line := range strings.Split(text, "\n") {
		m := reService.FindStringSubmatch(line)
		if m == nil || m[1] == "Name" {
			continue
		}
		s := Service{
			Name:   m[1],
			Proto:  m[2],
			Custom: strings.Contains(line, "User-defined") || (!strings.Contains(line, "Pre-defined") && strings.Contains(line, "Custom")),
		}
		if m[3] != "-" {
			lo, _ := strconv.Atoi(m[3])
			hi := lo
			if m[4] != "" {
				hi, _ = strconv.Atoi(m[4])
			}
			s.Lo, s.Hi = &lo, &hi
		}
		rows = append(rows, s)
	}
	return rows
}

var (
	reCfgAddrGroup = regexp.MustCompile(`^set group address "([^"]+)" "([^"]+)"(?:\s+(.*))?$`)
	reCfgSvcGroup  = regexp.MustCompile(`^set group service "([^"]+)"(?:\s+(.*))?$`)
	reCfgAddMember = regexp.MustCompile(`^add\s+"([^"]+)"`)
	reCfgComment   = regexp.MustCompile(`^comment\s+"([^"]*)"`)
	reCfgCustomSvc = regexp.MustCompile(`^set service "([^"]+)"\s+protocol\s+(\S+)(?:\s+src-port\s+(\d+)-(\d+))?(?:\s+dst-port\s+(\d+)-(\d+))?`)
)

// ParseAddressGroupsFromConfig parses 'set group address ...' lines from 'get config'.
func ParseAddressGroupsFromConfig(cfg string) []AddressGroup {
	var order []string
	byKey := map[string]*AddressGroup{}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		m := reCfgAddrGroup.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		zone, name, rest := m[1], m[2], strings.TrimSpace(m[3])
		key := zone + "\x00" + name
		g := byKey[key]
		if g == nil {
			g = &AddressGroup{Zone: zone, Name: name}
			byKey[key] = g
			order = append(order, key)
		}
		if mm := reCfgAddMember.FindStringSubmatch(rest); mm != nil {
			g.Members = append(g.Members, mm[1])
		} else if cm := reCfgComment.FindStringSubmatch(rest); cm != nil {
			g.Comment = cm[1]
		}
	}
	out := make([]AddressGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}

// ParseServiceGroupsFromConfig parses 'set group service ...' lines from 'get config'.
func ParseServiceGroupsFromConfig(cfg string) []ServiceGroup {
	var order []string
	byName := map[string]*ServiceGroup{}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		m := reCfgSvcGroup.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, rest := m[1], strings.TrimSpace(m[2])
		g := byName[name]
		if g == nil {
			g = &ServiceGroup{Name: name, Custom: true}
			byName[name] = g
			order = append(order, name)
		}
		if mm := reCfgAddMember.FindStringSubmatch(rest); mm != nil {
			g.Members = append(g.Members, mm[1])
		} else if cm := reCfgComment.FindStringSubmatch(rest); cm != nil {
			g.Comment = cm[1]
		}
	}
	out := make([]ServiceGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byName[k])
	}
	return out
}

// ParseCustomServiceNamesFromConfig returns the set of custom service names
// declared with 'set service "<name>" protocol ...' in 'get config'.
func ParseCustomServiceNamesFromConfig(cfg string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range strings.Split(cfg, "\n") {
		if m := reCfgCustomSvc.FindStringSubmatch(strings.TrimSpace(raw)); m != nil {
			out[m[1]] = true
		}
	}
	return out
}
