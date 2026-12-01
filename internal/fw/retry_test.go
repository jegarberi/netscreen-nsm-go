package fw

import (
	"reflect"
	"testing"
)

func TestRetrierRelaunchesOnlyReachableHosts(t *testing.T) {
	r := NewRetrier(nil, nil, nil)
	r.probe = func(h string) bool { return h == "up" }

	var got [][]string
	r.Add("Script preview", "script_preview", nil, []string{"down", "up"}, func(h []string) error {
		got = append(got, h)
		return nil
	})

	r.Check()
	if want := [][]string{{"up"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("relaunches = %v, want %v", got, want)
	}
	watches := r.List()
	if len(watches) != 1 || !reflect.DeepEqual(watches[0].Hosts, []string{"down"}) {
		t.Fatalf("still waiting = %+v, want one watch on [down]", watches)
	}

	// The waiting host comes up: its launch runs and the watch is removed.
	r.probe = func(string) bool { return true }
	r.Check()
	if want := [][]string{{"up"}, {"down"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("relaunches = %v, want %v", got, want)
	}
	if n := len(r.List()); n != 0 {
		t.Fatalf("watches left = %d, want 0", n)
	}
}

func TestRetrierCancel(t *testing.T) {
	r := NewRetrier(nil, nil, nil)
	r.probe = func(string) bool { return false }
	ran := false
	id := r.Add("x", "test", nil, []string{"a"}, func([]string) error { ran = true; return nil })
	if !r.Cancel(id) {
		t.Fatal("Cancel returned false for an existing watch")
	}
	r.probe = func(string) bool { return true }
	r.Check()
	if ran || len(r.List()) != 0 {
		t.Fatalf("canceled watch ran=%v remaining=%d", ran, len(r.List()))
	}
}
