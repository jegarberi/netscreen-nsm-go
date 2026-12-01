package web

import (
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"juniper/internal/fw"
)

func TestHTMXWiring(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := fw.NewRegistry()
	h := New(reg, db, fw.NewOps(reg, db), fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if b := rr.Body.String(); !strings.Contains(b, "hx-boost=true") || !strings.Contains(b, "src='"+htmxPath+"'") ||
		!strings.Contains(b, `"historyCacheSize":0`) {
		t.Error("page is not set up for htmx")
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", htmxPath, nil))
	if rr.Code != 200 || !strings.HasPrefix(rr.Body.String(), "var htmx=") {
		t.Errorf("htmx not served: %d", rr.Code)
	}
	// A POST answered with a page must not leave its own URL in the address bar.
	if rr := postFormReq(h, "/ops/apply", url.Values{"plan": {"x"}}, false); rr.Header().Get("HX-Push-Url") != "/" {
		t.Error("POST page would push its own URL")
	}
}

// Patterns that break silently under hx-boost.
func TestHTMXUnsafePatterns(t *testing.T) {
	bad := map[string]*regexp.Regexp{
		"download link without hx-boost=false":                 regexp.MustCompile(`<a(?: class=btn)? href=['"]/jobs/backup\?`),
		"form.submit() skips htmx; use requestSubmit()":        regexp.MustCompile(`\.submit\(\)`),
		"htmx ignores onsubmit=return confirm; use hx-confirm": regexp.MustCompile(`onsubmit=`),
		"timer outlives its page; use page.every":              regexp.MustCompile(`setInterval\(`),
		"use page.refresh":                                     regexp.MustCompile(`location\.reload\(`),
		"replaceState must keep htmx's history.state":          regexp.MustCompile(`replaceState\(null`),
	}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for why, re := range bad {
			if m := re.Find(src); m != nil {
				t.Errorf("%s: %q: %s", f, m, why)
			}
		}
	}
}
