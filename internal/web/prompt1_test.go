package web

import (
	"strings"
	"testing"

	"juniper/internal/fw"
)

func bptr(b bool) *bool { return &b }

// 1.2: the device "Fetch again" button is gated on SSH (port 22), not telnet.
func TestStatusHTMLSSHGating(t *testing.T) {
	// SSH open (telnet closed) -> enabled, even though telnet is down.
	open := statusHTML("1.2.3.4", fw.Reach{Ping: true, SSH: bptr(true), Telnet: bptr(false)}, nil)
	if !strings.Contains(open, "action=/device/refresh") || strings.Contains(open, "disabled") {
		t.Errorf("SSH open should enable Fetch again; got %q", open)
	}
	// SSH closed (telnet open) -> disabled with an SSH reason (old code wrongly allowed this).
	closed := statusHTML("1.2.3.4", fw.Reach{Ping: true, SSH: bptr(false), Telnet: bptr(true)}, nil)
	if !strings.Contains(closed, "disabled") || !strings.Contains(closed, "ssh port (22) closed") {
		t.Errorf("SSH closed should disable with an SSH reason; got %q", closed)
	}
}
