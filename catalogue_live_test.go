package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"
)

// TestCatalogueLive checks every built-in server's name exists and that TCP/HTTPS
// ones accept connections. It needs the internet, so it only runs when asked:
//
//	NW_LIVE=1 go test -run TestCatalogueLive -v .
//
// Run it before every release.
func TestCatalogueLive(t *testing.T) {
	if os.Getenv("NW_LIVE") == "" {
		t.Skip("set NW_LIVE=1 to check the built-in servers over the internet")
	}
	_, ts := catalogue()
	bad := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, tg := range ts {
		wg.Add(1)
		go func(tg Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			host, port := tg.Host, tg.Port
			if tg.Method == "http" {
				u, _ := url.Parse(tg.Host)
				host = u.Hostname()
				port = 443
				if u.Scheme == "http" {
					port = 80
				}
			}
			if port == 0 {
				port = 443 // ICMP hosts: just check the name and try 443/80 as a hint
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ips, err := net.DefaultResolver.LookupHost(ctx, host)
			res := ""
			if err != nil {
				res = "NO-NAME " + err.Error()
			} else if tg.Method != "icmp" && tg.Method != "dns" {
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
				if err != nil {
					res = "NO-CONNECT " + err.Error()
				} else {
					c.Close()
				}
			}
			if res != "" {
				mu.Lock()
				bad++
				t.Logf("%-14s %-6s %-45s %s (ips=%d)", tg.ID, tg.Method, host, res, len(ips))
				mu.Unlock()
			}
		}(tg)
	}
	wg.Wait()
	t.Logf("checked %d servers", len(ts))
	if bad > 0 {
		t.Errorf("%d built-in servers don't work", bad)
	}
}
