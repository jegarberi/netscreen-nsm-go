package screenos

import "testing"

// 1.3: SaveConfig relies on rejectRe to detect a rejected save.
func TestRejectRe(t *testing.T) {
	for _, s := range []string{"unknown keyword foo", "invalid argument", "permission denied"} {
		if !rejectRe.MatchString(s) {
			t.Errorf("rejectRe should match %q", s)
		}
	}
	for _, s := range []string{"", "ok", "configuration saved"} {
		if rejectRe.MatchString(s) {
			t.Errorf("rejectRe should not match %q", s)
		}
	}
}
