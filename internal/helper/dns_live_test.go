package helper

import (
	"os"
	"testing"
)

// TestListAdaptersLive reads (never changes) this PC's adapters:
//
//	NW_LIVE=1 go test -run TestListAdaptersLive -v ./internal/helper
func TestListAdaptersLive(t *testing.T) {
	if os.Getenv("NW_LIVE") == "" {
		t.Skip("set NW_LIVE=1")
	}
	a, err := listAdapters()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) == 0 {
		t.Fatal("no connected adapter found")
	}
	for _, x := range a {
		t.Logf("adapter %d: guid ok %v, fixed DNS %d, network DNS %d (read %d)", x.Index, guidRe.MatchString(x.GUID), len(splitServers(x.V4)), len(splitServers(x.V4DHCP)), len(dhcpServers(x.GUID)))
	}
}
