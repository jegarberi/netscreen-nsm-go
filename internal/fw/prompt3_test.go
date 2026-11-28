package fw

import "testing"

// 3.2: the same job ID cannot run twice concurrently.
func TestSchedulerNoOverlap(t *testing.T) {
	s := NewScheduler(nil, nil, nil)
	if !s.tryAcquire(5) {
		t.Fatal("first acquire should succeed")
	}
	if s.tryAcquire(5) {
		t.Fatal("second acquire of the same id must fail (overlap)")
	}
	s.release(5)
	if !s.tryAcquire(5) {
		t.Fatal("acquire after release should succeed")
	}
}

// 3.2: Stop is safe to call more than once.
func TestSchedulerStopIdempotent(t *testing.T) {
	s := NewScheduler(nil, nil, nil)
	s.Stop()
	s.Stop()
}

// 3.1: an identical consecutive scheduled backup is not stored again, but a manual
// backup always is, and a changed config always stores a new row.
func TestSaveBackupDedupScheduled(t *testing.T) {
	d, err := OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	jid := int64(1)
	id1 := d.SaveBackup("h", &jid, "set a\n")
	id2 := d.SaveBackup("h", &jid, "set a\n") // identical scheduled -> dedup
	if id1 != id2 {
		t.Fatalf("identical scheduled backup should dedup: %d vs %d", id1, id2)
	}
	if n := d.BackupCount("h"); n != 1 {
		t.Fatalf("expected 1 stored backup, got %d", n)
	}
	if id3 := d.SaveBackup("h", &jid, "set b\n"); id3 == id1 {
		t.Fatal("a changed config should store a new backup")
	}
	if id4 := d.SaveBackup("h", nil, "set b\n"); d.BackupCount("h") != 3 || id4 == 0 {
		t.Fatalf("a manual backup should always store (count=%d)", d.BackupCount("h"))
	}
}
