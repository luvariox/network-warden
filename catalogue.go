package main

import (
	"fmt"
	"strings"
)

// The built-in catalogue of things to measure. Each target has a tier: presets
// enable every target up to their tier (Minimum = 1 … Hardcore = 4). Country-
// specific targets (the user's ISP, other ISPs, international gateways) are not
// here: they are discovered automatically for whatever country the user is in.

func catalogue() ([]Group, []Target) {
	groups := []Group{
		{"lan", "Your router (LAN)", "lan", true, 1},
		{"isp", "Your ISP", "isp", true, 3},
		{"domestic", "In-country", "domestic", true, 5},
		{"upstream", "International gateways", "upstream", true, 5},
		{"edge", "Nearest internet edges", "edge", true, 3},
		{"dns", "DNS resolvers", "dns", true, 30},
		{"web", "Web checks (HTTPS)", "web", true, 300},
		{"cdn", "CDNs", "web", true, 300},
		{"india", "India", "region", true, 5},
		{"sea", "Singapore & South-East Asia", "region", true, 5},
		{"asia", "East Asia", "region", true, 10},
		{"oceania", "Australia", "region", true, 10},
		{"me", "Middle East & Africa", "region", true, 10},
		{"eu", "Europe", "region", true, 5},
		{"us", "North America", "region", true, 5},
		{"latam", "South America", "region", true, 10},
		{"cloud", "Cloud regions (AWS, DigitalOcean…)", "cloud", true, 30},
		{"services", "Websites & services", "service", true, 60},
		{"games", "Game servers", "game", true, 20},
		{"pay", "Payments & banking", "service", true, 120},
	}
	var t []Target
	add := func(tier int, id, name, group, method, host string, port int) {
		t = append(t, Target{ID: id, Name: name, Group: group, Method: method, Host: host, Port: port, Tier: tier})
	}
	web := func(tier int, id, name, group, url string, expect int) {
		t = append(t, Target{ID: id, Name: name, Group: group, Method: "http", Host: url, Expect: expect, Tier: tier})
	}
	// Edges (anycast — answered from the nearest city)
	add(1, "edge-cf", "Cloudflare 1.1.1.1", "edge", "icmp", "1.1.1.1", 0)
	add(1, "edge-google", "Google 8.8.8.8", "edge", "icmp", "8.8.8.8", 0)
	add(2, "edge-quad9", "Quad9 9.9.9.9", "edge", "icmp", "9.9.9.9", 0)
	add(3, "edge-cf2", "Cloudflare 1.0.0.1", "edge", "icmp", "1.0.0.1", 0)
	add(3, "edge-opendns", "OpenDNS 208.67.222.222", "edge", "icmp", "208.67.222.222", 0)
	// DNS resolvers (queries a real name each time, timing the resolver itself)
	add(1, "dns-cf", "Cloudflare DNS", "dns", "dns", "1.1.1.1", 53)
	add(2, "dns-google", "Google DNS", "dns", "dns", "8.8.8.8", 53)
	add(2, "dns-quad9", "Quad9 DNS", "dns", "dns", "9.9.9.9", 53)
	add(3, "dns-opendns", "OpenDNS", "dns", "dns", "208.67.222.222", 53)
	add(3, "dns-adguard", "AdGuard DNS", "dns", "dns", "94.140.14.14", 53)
	add(4, "dns-controld", "Control D", "dns", "dns", "76.76.2.0", 53)
	add(4, "dns-cleanbrowsing", "CleanBrowsing", "dns", "dns", "185.228.168.9", 53)
	// Web
	web(1, "web-google", "Google (HTTPS)", "web", "https://www.google.com/generate_204", 204)
	web(2, "web-youtube", "YouTube (HTTPS)", "web", "https://www.youtube.com/generate_204", 204)
	web(2, "web-cf", "Cloudflare (HTTPS)", "web", "https://www.cloudflare.com/cdn-cgi/trace", 200)
	web(3, "web-ms", "Microsoft connectivity test", "web", "http://www.msftconnecttest.com/connecttest.txt", 200)
	web(3, "web-apple", "Apple connectivity test", "web", "http://captive.apple.com/hotspot-detect.html", 200)
	web(4, "web-firefox", "Firefox connectivity test", "web", "http://detectportal.firefox.com/success.txt", 200)
	// CDNs
	web(3, "cdn-akamai", "Akamai", "cdn", "https://www.akamai.com/", 0)
	web(3, "cdn-fastly", "Fastly", "cdn", "https://www.fastly.com/", 0)
	web(3, "cdn-jsdelivr", "jsDelivr", "cdn", "https://cdn.jsdelivr.net/", 0)
	web(4, "cdn-cloudfront", "Amazon CloudFront", "cdn", "https://d1.awsstatic.com/", 0)
	web(4, "cdn-azure", "Azure Front Door", "cdn", "https://azure.microsoft.com/", 0)
	// Regions — Vultr "ping" hosts exist in many cities and answer ICMP
	v := func(tier int, id, name, group, code string) {
		add(tier, id, name+" (Vultr)", group, "icmp", code+"-ping.vultr.com", 0)
	}
	v(1, "in-bom", "Mumbai", "india", "bom-in")
	v(2, "in-del", "Delhi", "india", "del-in")
	v(3, "in-blr", "Bangalore", "india", "blr-in")
	add(3, "in-aws", "AWS Mumbai (ap-south-1)", "india", "tcp", "dynamodb.ap-south-1.amazonaws.com", 443)
	add(1, "sg-vultr", "Singapore (Vultr)", "sea", "icmp", "sgp-ping.vultr.com", 0)
	add(2, "sg-hetzner", "Singapore (Hetzner)", "sea", "icmp", "sin-speed.hetzner.com", 0)
	add(2, "sg-aws", "AWS Singapore (ap-southeast-1)", "sea", "tcp", "dynamodb.ap-southeast-1.amazonaws.com", 443)
	add(3, "my-aws", "AWS Malaysia (ap-southeast-5)", "sea", "tcp", "dynamodb.ap-southeast-5.amazonaws.com", 443)
	add(3, "id-aws", "AWS Jakarta (ap-southeast-3)", "sea", "tcp", "dynamodb.ap-southeast-3.amazonaws.com", 443)
	add(4, "th-aws", "AWS Bangkok (ap-southeast-7)", "sea", "tcp", "dynamodb.ap-southeast-7.amazonaws.com", 443)
	v(2, "jp-vultr", "Tokyo", "asia", "hnd-jp")
	v(3, "kr-vultr", "Seoul", "asia", "sel-kor")
	add(3, "hk-aws", "AWS Hong Kong (ap-east-1)", "asia", "tcp", "dynamodb.ap-east-1.amazonaws.com", 443)
	add(4, "tw-aws", "AWS Taipei (ap-east-2)", "asia", "tcp", "dynamodb.ap-east-2.amazonaws.com", 443)
	v(2, "au-syd", "Sydney", "oceania", "syd-au")
	v(4, "au-mel", "Melbourne", "oceania", "mel-au")
	add(2, "me-aws", "AWS UAE (me-central-1)", "me", "tcp", "dynamodb.me-central-1.amazonaws.com", 443)
	v(3, "il-tlv", "Tel Aviv", "me", "tlv-il")
	v(3, "za-jnb", "Johannesburg", "me", "jnb-za")
	add(4, "za-aws", "AWS Cape Town (af-south-1)", "me", "tcp", "dynamodb.af-south-1.amazonaws.com", 443)
	v(1, "eu-fra", "Frankfurt", "eu", "fra-de")
	v(2, "eu-lon", "London", "eu", "lon-gb")
	add(2, "eu-hetzner", "Falkenstein (Hetzner)", "eu", "icmp", "fsn1-speed.hetzner.com", 0)
	v(3, "eu-ams", "Amsterdam", "eu", "ams-nl")
	v(3, "eu-par", "Paris", "eu", "par-fr")
	v(4, "eu-waw", "Warsaw", "eu", "waw-pl")
	v(4, "eu-mad", "Madrid", "eu", "mad-es")
	v(4, "eu-sto", "Stockholm", "eu", "sto-se")
	add(4, "eu-ovh", "Roubaix (OVH)", "eu", "icmp", "proof.ovh.net", 0)
	add(3, "eu-aws", "AWS Frankfurt (eu-central-1)", "eu", "tcp", "dynamodb.eu-central-1.amazonaws.com", 443)
	v(1, "us-nj", "New Jersey", "us", "nj-us")
	v(2, "us-sjc", "Silicon Valley", "us", "sjo-ca-us")
	add(2, "us-ash", "Ashburn (Hetzner)", "us", "icmp", "ash-speed.hetzner.com", 0)
	v(3, "us-chi", "Chicago", "us", "il-us")
	v(3, "us-dal", "Dallas", "us", "tx-us")
	v(3, "us-lax", "Los Angeles", "us", "lax-ca-us")
	v(4, "us-sea", "Seattle", "us", "wa-us")
	v(4, "us-mia", "Miami", "us", "fl-us")
	v(4, "us-atl", "Atlanta", "us", "ga-us")
	v(3, "ca-tor", "Toronto", "us", "tor-ca")
	add(3, "us-aws", "AWS Virginia (us-east-1)", "us", "tcp", "dynamodb.us-east-1.amazonaws.com", 443)
	v(3, "br-sao", "São Paulo", "latam", "sao-br")
	v(4, "mx-mex", "Mexico City", "latam", "mex-mx")
	v(4, "cl-scl", "Santiago", "latam", "scl-cl")
	// Cloud regions (DigitalOcean's storage endpoints; its speedtest-* names were retired)
	do := func(tier int, id, region, name string) {
		add(tier, "do-"+id, "DigitalOcean "+name, "cloud", "tcp", region+".digitaloceanspaces.com", 443)
	}
	do(3, "sgp1", "sgp1", "Singapore")
	do(3, "blr1", "blr1", "Bangalore")
	do(4, "fra1", "fra1", "Frankfurt")
	do(4, "lon1", "lon1", "London")
	do(4, "nyc1", "nyc3", "New York")
	do(4, "sfo2", "sfo3", "San Francisco")
	do(4, "syd1", "syd1", "Sydney")
	aws := func(tier int, region, name string) {
		add(tier, "aws-"+region, "AWS "+name+" ("+region+")", "cloud", "tcp", "dynamodb."+region+".amazonaws.com", 443)
	}
	aws(4, "ap-northeast-2", "Seoul")
	aws(4, "eu-west-1", "Ireland")
	aws(4, "us-west-2", "Oregon")
	aws(4, "sa-east-1", "São Paulo")
	// Services (TCP connect to the real service)
	svc := func(tier int, id, name, host string, port int) {
		add(tier, "svc-"+id, name, "services", "tcp", host, port)
	}
	svc(1, "google", "Google", "www.google.com", 443)
	svc(1, "youtube", "YouTube", "www.youtube.com", 443)
	svc(2, "facebook", "Facebook", "www.facebook.com", 443)
	svc(2, "whatsapp", "WhatsApp", "web.whatsapp.com", 443)
	svc(2, "m365", "Microsoft 365 / Outlook", "outlook.office365.com", 443)
	svc(2, "teams", "Microsoft Teams", "teams.microsoft.com", 443)
	svc(2, "zoom", "Zoom", "zoom.us", 443)
	svc(2, "meet", "Google Meet", "meet.google.com", 443)
	svc(2, "github", "GitHub", "github.com", 443)
	svc(2, "discord", "Discord", "discord.com", 443)
	svc(3, "ytlive", "YouTube Live ingest (RTMP)", "a.rtmp.youtube.com", 1935)
	svc(3, "twitch", "Twitch ingest", "ingest.global-contribute.live-video.net", 443)
	svc(3, "netflix", "Netflix", "www.netflix.com", 443)
	svc(3, "slack", "Slack", "slack.com", 443)
	svc(3, "chatgpt", "ChatGPT", "chatgpt.com", 443)
	svc(3, "claude", "Claude", "claude.ai", 443)
	svc(3, "instagram", "Instagram", "www.instagram.com", 443)
	svc(3, "telegram", "Telegram", "web.telegram.org", 443)
	svc(4, "tiktok", "TikTok", "www.tiktok.com", 443)
	svc(4, "x", "X (Twitter)", "x.com", 443)
	svc(4, "spotify", "Spotify", "open.spotify.com", 443)
	svc(4, "dropbox", "Dropbox", "www.dropbox.com", 443)
	svc(4, "gdrive", "Google Drive", "drive.google.com", 443)
	svc(4, "onedrive", "OneDrive", "onedrive.live.com", 443)
	svc(4, "icloud", "iCloud", "www.icloud.com", 443)
	svc(4, "reddit", "Reddit", "www.reddit.com", 443)
	svc(4, "wikipedia", "Wikipedia", "www.wikipedia.org", 443)
	svc(4, "amazon", "Amazon", "www.amazon.com", 443)
	// Games: Steam Datagram Relay (CS2, Dota 2, Deadlock…), IPs refreshed daily from Valve
	steam := func(tier int, pop, city, ip string) {
		t = append(t, Target{ID: "game-steam-" + pop, Name: "Steam (CS2/Dota 2) " + city, Group: "games", Method: "icmp", Host: ip, SteamPop: pop, Tier: tier})
	}
	steam(2, "sgp", "Singapore", "103.10.124.116")
	steam(2, "bom2", "Mumbai", "155.133.224.20")
	steam(3, "maa2", "Chennai", "155.133.225.18")
	steam(3, "hkg", "Hong Kong", "103.28.54.163")
	steam(3, "dxb", "Dubai", "185.25.183.163")
	steam(4, "fra", "Frankfurt", "155.133.226.68")
	steam(4, "tyo", "Tokyo", "45.121.186.1")
	add(3, "game-aws-sg", "AWS Singapore game region (PUBG, Fortnite, Apex…)", "games", "tcp", "dynamodb.ap-southeast-1.amazonaws.com", 443)
	add(3, "game-psn", "PlayStation Network", "games", "tcp", "ca.account.sony.com", 443)
	add(3, "game-xbox", "Xbox network", "games", "tcp", "xsts.auth.xboxlive.com", 443)
	add(3, "game-epic", "Epic Games", "games", "tcp", "www.epicgames.com", 443)
	add(4, "game-riot", "Riot Games", "games", "tcp", "auth.riotgames.com", 443)
	add(4, "game-ea", "EA app", "games", "tcp", "accounts.ea.com", 443)
	add(4, "game-battlenet", "Battle.net", "games", "tcp", "account.battle.net", 443)
	add(4, "game-steamstore", "Steam store & login", "games", "tcp", "store.steampowered.com", 443)
	// Payments
	add(4, "pay-paypal", "PayPal", "pay", "tcp", "www.paypal.com", 443)
	add(4, "pay-stripe", "Stripe", "pay", "tcp", "api.stripe.com", 443)
	add(4, "pay-wise", "Wise", "pay", "tcp", "wise.com", 443)
	add(4, "pay-visa", "Visa", "pay", "tcp", "www.visa.com", 443)
	add(4, "pay-mastercard", "Mastercard", "pay", "tcp", "www.mastercard.com", 443)
	return groups, t
}

// ---------- presets ----------

// Preset is a monitoring intensity, like graphics presets in games.
type Preset struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Tier        int                `json:"tier"`
	Intervals   map[string]float64 `json:"intervals"` // seconds per group role
	AppsMin     int                `json:"appsMin"`
	StatusMin   int                `json:"statusMin"`
	TraceMin    int                `json:"traceMin"`
	MTR         bool               `json:"mtr"`
	MTRSec      int                `json:"mtrSec"`
	Recommended bool               `json:"recommended,omitempty"`
}

// Presets in order from lightest to heaviest.
var Presets = []Preset{
	{ID: "minimum", Name: "Minimum", Tier: 1, AppsMin: 30, StatusMin: 30, TraceMin: 180, MTRSec: 30,
		Description: "Just enough to catch outages and tell you whose fault they are. For metered or slow connections.",
		Intervals:   map[string]float64{"lan": 5, "isp": 15, "domestic": 30, "upstream": 30, "edge": 15, "dns": 120, "web": 900, "region": 60, "cloud": 300, "service": 600, "game": 120}},
	{ID: "low", Name: "Low", Tier: 2, AppsMin: 15, StatusMin: 15, TraceMin: 120, MTRSec: 20,
		Description: "Light background checks with the most important regions and apps.",
		Intervals:   map[string]float64{"lan": 2, "isp": 5, "domestic": 10, "upstream": 10, "edge": 5, "dns": 60, "web": 600, "region": 20, "cloud": 120, "service": 180, "game": 60}},
	{ID: "balanced", Name: "Balanced", Tier: 2, AppsMin: 10, StatusMin: 10, TraceMin: 30, MTR: true, MTRSec: 30, Recommended: true,
		Description: "Catches short drops, lag spikes and app problems with negligible data use. Right for almost everyone.",
		Intervals:   map[string]float64{"lan": 1, "isp": 3, "domestic": 5, "upstream": 5, "edge": 3, "dns": 30, "web": 300, "region": 5, "cloud": 60, "service": 60, "game": 20}},
	{ID: "high", Name: "High", Tier: 3, AppsMin: 5, StatusMin: 5, TraceMin: 20, MTR: true, MTRSec: 10,
		Description: "More regions, cloud and game servers, faster checks. For gamers, streamers and remote workers.",
		Intervals:   map[string]float64{"lan": 1, "isp": 2, "domestic": 3, "upstream": 3, "edge": 2, "dns": 15, "web": 120, "region": 3, "cloud": 30, "service": 30, "game": 10}},
	{ID: "hardcore", Name: "Hardcore", Tier: 4, AppsMin: 2, StatusMin: 3, TraceMin: 10, MTR: true, MTRSec: 5,
		Description: "Everything in the catalogue, as often as is sensible. For proving a problem to your ISP.",
		Intervals:   map[string]float64{"lan": 0.5, "isp": 1, "domestic": 2, "upstream": 2, "edge": 1, "dns": 10, "web": 60, "region": 1, "cloud": 15, "service": 20, "game": 5}},
}

func presetByID(id string) *Preset {
	for i := range Presets {
		if Presets[i].ID == id {
			return &Presets[i]
		}
	}
	return nil
}

func presetTier(id string) int {
	if p := presetByID(id); p != nil {
		return p.Tier
	}
	return 4 // custom: new catalogue targets appear but follow the user's own picks
}

// applyPreset sets intervals, enabled targets and check frequencies. User-added
// targets (tier 0) are left alone.
func applyPreset(c *Config, id string) error {
	p := presetByID(id)
	if p == nil {
		return fmt.Errorf("unknown preset %q", id)
	}
	c.Preset = id
	for i := range c.Groups {
		g := &c.Groups[i]
		if iv, ok := p.Intervals[g.Role]; ok {
			g.IntervalSec = iv
		}
		g.Enabled = true
	}
	for i := range c.Targets {
		if c.Targets[i].Tier > 0 {
			c.Targets[i].Enabled = c.Targets[i].Tier <= p.Tier
		}
	}
	ch := &c.Checks
	ch.Adapter, ch.WiFi, ch.AutoGateway, ch.AutoISPHop, ch.AutoSysDNS, ch.SteamUpdate, ch.ThisPC = true, true, true, true, true, true, true
	ch.CountryTargets, ch.AppUsage, ch.RouterBrand = true, true, true
	ch.PublicIP = PeriodicCheck{true, 5}
	ch.NAT = PeriodicCheck{true, 30}
	ch.MTU = PeriodicCheck{true, 60}
	ch.IPv6 = PeriodicCheck{true, 10}
	ch.DNSHijack = PeriodicCheck{true, 30}
	ch.Captive = PeriodicCheck{true, 5}
	ch.DoH = PeriodicCheck{p.Tier >= 2, 15}
	ch.Apps = PeriodicCheck{true, p.AppsMin}
	ch.StatusPages = PeriodicCheck{true, p.StatusMin}
	ch.Traceroute = PeriodicCheck{true, p.TraceMin}
	ch.TraceOnIssue = true
	ch.MTR, ch.MTRIntervalSec = p.MTR, p.MTRSec
	for _, a := range appCatalogue() {
		if _, set := c.Apps[a.ID]; !set || id != "custom" {
			c.Apps[a.ID] = a.Tier <= p.Tier
		}
	}
	return nil
}

// probeBytes approximates bytes on the wire per probe (both directions).
func probeBytes(method string) float64 {
	switch method {
	case "icmp":
		return 2 * (32 + 28 + 18)
	case "tcp":
		return 7 * 58
	case "udp":
		return 2 * (20 + 28 + 18) * 5
	case "dns":
		return 2 * 110
	case "http":
		return 7000
	}
	return 100
}

// EstimateMBPerHour predicts background data use for a configuration.
// autoTargets is the number of auto-discovered targets per role.
func EstimateMBPerHour(c *Config, autoTargets map[string]int) float64 {
	var bytes float64
	iv := map[string]float64{}
	role := map[string]string{}
	for _, g := range c.Groups {
		if g.Enabled {
			iv[g.ID] = g.IntervalSec
			role[g.Role] = g.ID
		}
	}
	for _, t := range c.Targets {
		if s := iv[t.Group]; t.Enabled && s > 0 {
			bytes += 3600 / s * probeBytes(t.Method)
		}
	}
	for r, n := range autoTargets {
		if gid, ok := role[r]; ok {
			bytes += float64(n) * 3600 / iv[gid] * probeBytes("icmp")
		}
	}
	if c.Checks.Apps.Enabled {
		n := 0
		for _, on := range c.Apps {
			if on {
				n++
			}
		}
		bytes += float64(n) * 3 * 6000 * 60 / float64(c.Checks.Apps.IntervalMin)
	}
	if c.Checks.MTR && c.Checks.MTRIntervalSec > 0 {
		bytes += 2 * 15 * 3600 / float64(c.Checks.MTRIntervalSec) * probeBytes("icmp")
	}
	if c.Checks.StatusPages.Enabled {
		bytes += 6 * 15000 * 60 / float64(c.Checks.StatusPages.IntervalMin)
	}
	if c.Checks.Traceroute.Enabled {
		bytes += 8 * 30 * 3 * probeBytes("icmp") * 60 / float64(c.Checks.Traceroute.IntervalMin)
	}
	bytes += 4 * 8000 * 60 / 5 // public IP, captive portal, IPv6 and other small checks
	return bytes / 1e6
}

// retiredHosts lists built-in servers whose owners removed them, by id and the
// address older versions copied into settings. On load, an unedited copy gets
// the current catalogue entry, or is dropped if the server is gone for good.
var retiredHosts = map[string]string{
	"jp-osaka": "itm-jp-ping.vultr.com",             // Vultr no longer has this name
	"me-bah":   "dynamodb.me-south-1.amazonaws.com", // unreachable from everywhere (checked with Globalping)
	"do-sgp1":  "speedtest-sgp1.digitalocean.com",
	"do-blr1":  "speedtest-blr1.digitalocean.com",
	"do-fra1":  "speedtest-fra1.digitalocean.com",
	"do-lon1":  "speedtest-lon1.digitalocean.com",
	"do-nyc1":  "speedtest-nyc1.digitalocean.com",
	"do-sfo2":  "speedtest-sfo2.digitalocean.com",
	"do-syd1":  "speedtest-syd1.digitalocean.com",
}

// repairRetired updates or removes unedited copies of retired built-in servers.
func repairRetired(c *Config, current []Target) {
	cur := map[string]Target{}
	for _, t := range current {
		cur[t.ID] = t
	}
	out := c.Targets[:0]
	for _, t := range c.Targets {
		if old, ok := retiredHosts[t.ID]; ok && strings.EqualFold(t.Host, old) {
			nt, still := cur[t.ID]
			if !still {
				continue // gone for good
			}
			t.Host, t.Method, t.Port, t.Name = nt.Host, nt.Method, nt.Port, nt.Name
		}
		out = append(out, t)
	}
	c.Targets = out
}
