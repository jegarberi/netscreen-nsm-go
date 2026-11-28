package fw

import (
	"reflect"
	"strings"
	"testing"
)

func TestDiffConfigs(t *testing.T) {
	running := "set a\nset b\nset c\n"
	backup := "set a\nset b\nset d\n"
	d := DiffConfigs(running, backup)
	if len(d.BackupOnly) != 1 || d.BackupOnly[0] != "set d" {
		t.Fatalf("BackupOnly = %v, want [set d]", d.BackupOnly)
	}
	if len(d.RunningOnly) != 1 || d.RunningOnly[0] != "set c" {
		t.Fatalf("RunningOnly = %v, want [set c]", d.RunningOnly)
	}
	if !d.Differs() {
		t.Fatal("should differ")
	}
	// Order-independent, blank-line and surrounding-whitespace tolerant.
	same := DiffConfigs("set a\n\n  set b \n", "set b\nset a\n")
	if same.Differs() {
		t.Fatalf("should not differ: %+v", same)
	}
}

// A policy block that differs by one inner line must be emitted whole (opener +
// body + exit), and the "Total Config size" header must never leak into the diff.
func TestDiffBlockAwareAndHeader(t *testing.T) {
	backup := "Total Config size 42:\nset clock x\nset policy id 7\nset service \"a\"\nexit\n"
	running := "set clock x\nset policy id 7\nexit\n"
	d := DiffConfigs(running, backup)
	want := []string{"set policy id 7", `set service "a"`, "exit"}
	if !reflect.DeepEqual(d.BackupOnly, want) {
		t.Fatalf("BackupOnly = %v, want whole block %v", d.BackupOnly, want)
	}
	if !reflect.DeepEqual(d.RunningOnly, []string{"set policy id 7", "exit"}) {
		t.Fatalf("RunningOnly = %v, want the running block", d.RunningOnly)
	}
	for _, l := range append(append([]string{}, d.BackupOnly...), d.RunningOnly...) {
		if strings.Contains(l, "Total Config size") {
			t.Fatalf("header leaked into diff: %q", l)
		}
	}
	// An identical policy block (header aside) is not a difference.
	if DiffConfigs(backup, "set clock x\nset policy id 7\nset service \"a\"\nexit\n").Differs() {
		t.Fatal("identical blocks should not differ")
	}
}
