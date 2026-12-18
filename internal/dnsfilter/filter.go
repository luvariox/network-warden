// Package dnsfilter is a small DNS forwarder that answers "nothing here" for
// names on block lists and passes everything else to the normal DNS servers.
package dnsfilter

import (
	"bufio"
	"io"
	"strings"
)

// Rules decides whether a name is blocked. Lists in adblock style (||name^)
// also block every subdomain; hosts-file and plain lists block the exact name.
type Rules struct {
	exact  map[string]uint16 // name -> 1 + list index
	suffix map[string]uint16
	allowX map[string]bool
	allowS map[string]bool
	names  []string // list names by index
}

// NewRules returns an empty rule set.
func NewRules() *Rules {
	return &Rules{exact: map[string]uint16{}, suffix: map[string]uint16{}, allowX: map[string]bool{}, allowS: map[string]bool{}}
}

// Len is the number of block rules.
func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.exact) + len(r.suffix)
}

// AddList reads a block list (hosts, adblock or one name per line) and
// returns how many block rules it added. Adblock exceptions (@@||name^)
// become allow rules.
func (r *Rules) AddList(name string, rd io.Reader) int {
	r.names = append(r.names, name)
	idx := uint16(len(r.names))
	n := 0
	sc := bufio.NewScanner(io.LimitReader(rd, 64<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		d, sub, allow, ok := parseLine(sc.Text())
		if !ok {
			continue
		}
		switch {
		case allow && sub:
			r.allowS[d] = true
		case allow:
			r.allowX[d] = true
		case sub:
			if _, dup := r.suffix[d]; !dup {
				r.suffix[d] = idx
				n++
			}
		default:
			if _, dup := r.exact[d]; !dup {
				r.exact[d] = idx
				n++
			}
		}
	}
	return n
}

// Block adds the user's own names (each also blocks its subdomains).
func (r *Rules) Block(names []string) {
	r.names = append(r.names, "Your block list")
	idx := uint16(len(r.names))
	for _, d := range names {
		if d = Normalize(d); d != "" {
			r.suffix[d] = idx
		}
	}
}

// Allow adds names that are never blocked (including their subdomains).
func (r *Rules) Allow(names []string) {
	for _, d := range names {
		if d = Normalize(d); d != "" {
			r.allowS[d] = true
		}
	}
}

// Match reports whether name is blocked and by which list.
func (r *Rules) Match(name string) (bool, string) {
	if r == nil {
		return false, ""
	}
	name = Normalize(name)
	if name == "" || r.allowX[name] {
		return false, ""
	}
	for d := name; ; {
		if r.allowS[d] {
			return false, ""
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	if i, ok := r.exact[name]; ok {
		return true, r.names[i-1]
	}
	for d := name; ; {
		if i, ok := r.suffix[d]; ok {
			return true, r.names[i-1]
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return false, ""
}

// Normalize lower-cases a name and drops a trailing dot, a scheme or a path.
// It returns "" for something that isn't a host name.
func Normalize(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return s
}

var localNames = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "0.0.0.0": true}

// parseLine understands:
//
//	0.0.0.0 ads.example.com      (hosts file)
//	ads.example.com              (plain)
//	||ads.example.com^           (adblock, blocks subdomains too)
//	@@||good.example.com^        (adblock exception)
//
// Adblock rules with options or paths are skipped: they aren't about DNS.
func parseLine(line string) (name string, sub, allow, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
		return "", false, false, false
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if strings.HasPrefix(line, "@@") {
		allow = true
		line = line[2:]
	}
	if strings.HasPrefix(line, "||") {
		rest := line[2:]
		end := strings.IndexByte(rest, '^')
		if end < 0 || (end+1 < len(rest) && rest[end+1:] != "|") {
			return "", false, false, false // has options or more after ^
		}
		d := Normalize(rest[:end])
		if d == "" || strings.ContainsAny(rest[:end], "*/") {
			return "", false, false, false
		}
		return d, true, allow, true
	}
	if allow {
		return "", false, false, false
	}
	f := strings.Fields(line)
	switch len(f) {
	case 1:
		if strings.ContainsAny(f[0], "*/|^$") {
			return "", false, false, false
		}
		d := Normalize(f[0])
		return d, false, false, d != ""
	default:
		if f[0] != "0.0.0.0" && f[0] != "127.0.0.1" && f[0] != "::" && f[0] != "::1" && f[0] != "::0" {
			return "", false, false, false
		}
		if localNames[f[1]] {
			return "", false, false, false
		}
		d := Normalize(f[1])
		return d, false, false, d != ""
	}
}
