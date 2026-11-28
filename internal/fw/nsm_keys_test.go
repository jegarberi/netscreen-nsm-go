package fw

import (
	"testing"
	"time"
)

func TestNSMDeviceKeysDB(t *testing.T) {
	db, err := OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	t1 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	id1 := "012345678901234567890123456789012345678901"
	id2 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	db.SaveNSMDeviceKey(id1, "192.168.1.1", "pepe00", "0020deadbeef", t1)
	db.SaveNSMDeviceKey(id2, "192.168.1.2", "otp2", "0020cafebabe", t2)

	got := db.NSMDeviceKeys()
	if len(got) != 2 {
		t.Fatalf("NSMDeviceKeys count = %d, want 2", len(got))
	}
	// Newest first.
	if got[0].DeviceID != id2 || got[1].DeviceID != id1 {
		t.Fatalf("order = [%s, %s], want [%s, %s]", got[0].DeviceID, got[1].DeviceID, id2, id1)
	}

	// Upsert updates IP/pub/timestamp.
	t3 := t2.Add(time.Minute)
	db.SaveNSMDeviceKey(id1, "192.168.1.10", "pepe01", "0020feedface", t3)
	got = db.NSMDeviceKeys()
	if len(got) != 2 || got[0].DeviceID != id1 || got[0].IP != "192.168.1.10" || got[0].OTP != "pepe01" || got[0].DevicePubHex != "0020feedface" {
		t.Fatalf("after upsert got = %+v", got)
	}

	db.DeleteNSMDeviceKey(id2)
	got = db.NSMDeviceKeys()
	if len(got) != 1 || got[0].DeviceID != id1 {
		t.Fatalf("after delete got = %+v", got)
	}
}
