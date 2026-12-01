package web

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nsp"
)

// The NSM poll returns only matching events newer than the last poll.
func TestNSMEventsPoll(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := fw.NewRegistry()
	h := New(reg, db, fw.NewOps(reg, db), fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()
	get := func(path string) string {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr.Body.String()
	}
	type reply struct {
		Seq    int64  `json:"seq"`
		Rows   string `json:"rows"`
		Paired string `json:"paired"`
	}
	poll := func(query string) (r reply) {
		if err := json.Unmarshal([]byte(get("/nsm/events?"+query)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	nsp.Events.Add("198.51.100.7", "nth-log", "old-event")
	m := regexp.MustCompile(`data-seq=(\d+) data-paired=(\w+)`).FindStringSubmatch(get("/nsm"))
	if m == nil {
		t.Fatal("page has no poll state")
	}
	if r := poll("after=" + m[1]); r.Rows != "" || fmt.Sprint(r.Seq) != m[1] || r.Paired != m[2] {
		t.Errorf("nothing new, got %+v (page %v)", r, m)
	}
	nsp.Events.Add("198.51.100.7", "nth-log", "new-a <b>")
	nsp.Events.Add("198.51.100.8", "nth-log", "new-b")
	r := poll("host=198.51.100.7&after=" + m[1])
	if !strings.Contains(r.Rows, "new-a &lt;b&gt;") || strings.Contains(r.Rows, "new-b") || strings.Contains(r.Rows, "old-event") {
		t.Errorf("wrong rows: %s", r.Rows)
	}
	if r2 := poll(fmt.Sprintf("after=%d", r.Seq)); r2.Rows != "" {
		t.Errorf("events sent twice: %s", r2.Rows)
	}
	db.SaveNSMDeviceKey("ab", "198.51.100.9", "", "", time.Now())
	if poll("after="+m[1]).Paired == m[2] {
		t.Error("a new paired device must change the fingerprint")
	}
}
