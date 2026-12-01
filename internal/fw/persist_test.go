package fw

import (
	"path/filepath"
	"testing"
)

// reopen closes db and opens the same file again, as a process restart would.
func reopen(t *testing.T, db *DB, path string) *DB {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	return db2
}

func TestTasksSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}

	m := NewTaskManager()
	m.SetStore(db)
	done := m.Create("test", "job", "finished", "", "", []string{"a"})
	done.SetItemOK(0, "ok", "out", "")
	done.Complete(TaskCompleted, "all good", "", "")

	// Left running: the process "dies" before Complete.
	stuck := m.Create("test", "job", "stuck", "", "", []string{"x", "y"})
	stuck.SetItemOK(0, "ok", "", "")

	db = reopen(t, db, path)
	defer db.Close()

	m2 := NewTaskManager()
	m2.SetStore(db)
	m2.Restore(db.LoadTasks())

	got, ok := m2.Get(done.ID())
	if !ok || got.Status != TaskCompleted || got.Message != "all good" || got.Succeeded != 1 {
		t.Fatalf("finished task after restart = %+v, ok=%v", got, ok)
	}
	if got.Items[0].Output != "out" {
		t.Fatalf("item output not restored: %q", got.Items[0].Output)
	}

	interrupted, ok := m2.Get(stuck.ID())
	if !ok {
		t.Fatal("running task not restored")
	}
	if interrupted.Status != TaskFailed || interrupted.Failed != 0 || interrupted.Succeeded != 1 {
		t.Fatalf("interrupted task = status %q failed=%d ok=%d", interrupted.Status, interrupted.Failed, interrupted.Succeeded)
	}
	if interrupted.Items[1].Status != TaskItemCancelled {
		t.Fatalf("queued item after restart = %q, want cancelled", interrupted.Items[1].Status)
	}
	// The fix-up is itself saved, so a second restart sees the same state.
	db = reopen(t, db, path)
	defer db.Close()
	if again := db.LoadTasks(); len(again) != 2 {
		t.Fatalf("stored tasks = %d, want 2", len(again))
	}
}

func TestRetryWatchSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.db")
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRetrier(nil, db, nil)
	r.probe = func(string) bool { return false }
	id := r.Add("Align policy IDs", "align_preview", []byte(`{}`), []string{"fw1", "fw2"}, func([]string) error { return nil })

	db = reopen(t, db, path)
	defer db.Close()

	var bound []string
	r2 := NewRetrier(nil, db, nil)
	r2.Restore(func(kind string, spec []byte) (func([]string) error, error) {
		if kind != "align_preview" {
			t.Fatalf("kind = %q", kind)
		}
		return func(h []string) error { bound = append(bound, h...); return nil }, nil
	})
	watches := r2.List()
	if len(watches) != 1 || watches[0].ID != id || len(watches[0].Hosts) != 2 {
		t.Fatalf("restored watches = %+v", watches)
	}

	r2.probe = func(h string) bool { return h == "fw2" }
	r2.Check()
	if len(bound) != 1 || bound[0] != "fw2" {
		t.Fatalf("relaunched hosts = %v, want [fw2]", bound)
	}
	if w := r2.List(); len(w) != 1 || len(w[0].Hosts) != 1 || w[0].Hosts[0] != "fw1" {
		t.Fatalf("still waiting = %+v", w)
	}

	// Canceling removes the row, so a further restart has nothing to restore.
	r2.Cancel(id)
	r3 := NewRetrier(nil, db, nil)
	r3.Restore(func(string, []byte) (func([]string) error, error) {
		t.Fatal("canceled watch should not be restored")
		return nil, nil
	})
}
