package fw

import (
	"regexp"
	"strings"
)

// ConfigDiff is the difference between a device's running config and a stored
// backup, as ScreenOS 'get config' units (see configUnits). The BackupOnly units
// are valid CLI that can be sent as-is to move the running config toward backup.
type ConfigDiff struct {
	BackupOnly  []string // in the backup, not running: apply these to restore
	RunningOnly []string // running now, not in the backup: extra config (not auto-removed)
}

// Differs reports whether the configs differ at all.
func (d ConfigDiff) Differs() bool { return len(d.BackupOnly) > 0 || len(d.RunningOnly) > 0 }

// DiffConfigs compares two 'get config' dumps unit by unit. A unit is a standalone
// set/unset line or a whole context block (opener … exit); if any line of a block
// differs, the entire block appears in the result, in order, so it stays valid CLI.
func DiffConfigs(running, backup string) ConfigDiff {
	rUnits := configUnits(running)
	bUnits := configUnits(backup)
	rset := make(map[string]bool, len(rUnits))
	for _, u := range rUnits {
		rset[u] = true
	}
	bset := make(map[string]bool, len(bUnits))
	for _, u := range bUnits {
		bset[u] = true
	}
	return ConfigDiff{
		BackupOnly:  unitsNotIn(bUnits, rset),
		RunningOnly: unitsNotIn(rUnits, bset),
	}
}

// unitsNotIn returns the flattened lines of the units not present in set,
// de-duplicated by unit and kept in order.
func unitsNotIn(units []string, set map[string]bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range units {
		if set[u] || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, strings.Split(u, "\n")...)
	}
	return out
}

// openerRe matches the ScreenOS sub-mode openers (closed by a later "exit") that
// appear bare in 'get config': a policy-edit, a vrouter, or a vpn context. A line
// with trailing arguments (e.g. "set policy id 5 from …") is a standalone command,
// not an opener. Unrecognized blocks fall back to per-line units (no regression).
var openerRe = regexp.MustCompile(`(?i)^(set policy id \d+|set vrouter ("[^"]*"|[^ ]+)|set vpn ("[^"]*"|[^ ]+))$`)

func isConfigCmd(s string) bool {
	return strings.HasPrefix(s, "set ") || strings.HasPrefix(s, "unset ")
}

// configUnits parses a 'get config' dump into units. Non-command lines (such as
// the "Total Config size NNN:" header) and blanks are dropped so they never cause
// a false diff or get sent on upload.
func configUnits(s string) []string {
	raw := strings.Split(s, "\n")
	lines := make([]string, len(raw))
	for i, ln := range raw {
		lines[i] = strings.TrimSpace(ln)
	}
	var units []string
	for i := 0; i < len(lines); {
		ln := lines[i]
		if ln == "" || (!isConfigCmd(ln) && ln != "exit") {
			i++
			continue
		}
		if openerRe.MatchString(ln) {
			block := []string{ln}
			i++
			for depth := 1; i < len(lines) && depth > 0; i++ {
				l2 := lines[i]
				if l2 == "" {
					continue
				}
				block = append(block, l2)
				if openerRe.MatchString(l2) {
					depth++
				} else if l2 == "exit" {
					depth--
				}
			}
			units = append(units, strings.Join(block, "\n"))
			continue
		}
		units = append(units, ln)
		i++
	}
	return units
}
