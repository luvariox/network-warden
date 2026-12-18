package dnsfilter

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestRealListsLive parses downloaded lists from a folder:
//
//	NW_LISTS=<folder> go test -run TestRealListsLive -v ./internal/dnsfilter
func TestRealListsLive(t *testing.T) {
	dir := os.Getenv("NW_LISTS")
	if dir == "" {
		t.Skip("set NW_LISTS")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	all := NewRules()
	for _, f := range files {
		h, _ := os.Open(f)
		one := NewRules()
		n := one.AddList(filepath.Base(f), h)
		h.Seek(0, 0)
		all.AddList(filepath.Base(f), h)
		h.Close()
		t.Logf("%-14s %7d rules (%d exact, %d with subdomains, %d exceptions)", filepath.Base(f), n, len(one.exact), len(one.suffix), len(one.allowS)+len(one.allowX))
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	st := time.Now()
	for i := 0; i < 100000; i++ {
		all.Match("a.b.c.doubleclick.net")
	}
	t.Logf("all together: %d rules, heap %d MB, %v per lookup", all.Len(), m.HeapAlloc>>20, time.Since(st)/100000)
	for _, n := range []string{"doubleclick.net", "ad.doubleclick.net", "www.google.com", "github.com", "www.facebook.com", "connect.facebook.net"} {
		b, l := all.Match(n)
		t.Logf("%-22s blocked=%v %s", n, b, l)
	}
}
