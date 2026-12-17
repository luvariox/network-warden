package main

import (
	"github.com/luvariox/network-warden/internal/probe"
)

// App is an application whose real dependencies are tested: not "is the website
// up" but "can I log in, send messages, load photos, join a voice call".
type App struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Category   string           `json:"category"` // chat | voice | video | work | social | games | ai
	Tier       int              `json:"tier"`
	Checks     []probe.AppCheck `json:"checks"`
	StatusPage string           `json:"statusPage,omitempty"` // Atlassian Statuspage base URL
}

func appCatalogue() []App {
	https := func(id, name, url string, critical bool) probe.AppCheck {
		return probe.AppCheck{ID: id, Name: name, Kind: "https", URL: url, AnyStatus: true, Critical: critical}
	}
	tls := func(id, name, host string, port int, critical bool) probe.AppCheck {
		return probe.AppCheck{ID: id, Name: name, Kind: "tls", Host: host, Port: port, Critical: critical}
	}
	tcp := func(id, name, host string, port int, critical bool) probe.AppCheck {
		return probe.AppCheck{ID: id, Name: name, Kind: "tcp", Host: host, Port: port, Critical: critical}
	}
	udp := func(id, name, host string, port int) probe.AppCheck {
		return probe.AppCheck{ID: id, Name: name, Kind: "udp", Host: host, Port: port, Critical: true, SlowMs: 250}
	}
	return []App{
		{ID: "discord", Name: "Discord", Category: "voice", Tier: 1, StatusPage: "https://discordstatus.com", Checks: []probe.AppCheck{
			https("discord-api", "Log in & messages (API)", "https://discord.com/api/v10/gateway", true),
			tls("discord-gateway", "Live connection (gateway)", "gateway.discord.gg", 443, true),
			https("discord-cdn", "Images & files (CDN)", "https://cdn.discordapp.com/", false),
			https("discord-media", "Media previews", "https://media.discordapp.net/", false),
			{ID: "discord-voice", Name: "Voice & video servers (UDP)", Kind: "discord-voice", Critical: true, SlowMs: 200},
		}},
		{ID: "whatsapp", Name: "WhatsApp", Category: "chat", Tier: 1, Checks: []probe.AppCheck{
			// WhatsApp chat uses the Noise protocol, not TLS: a plain connect test is the honest check.
			tcp("wa-chat", "Messages (chat server)", "g.whatsapp.net", 443, true),
			tcp("wa-chat-5222", "Messages (port 5222)", "g.whatsapp.net", 5222, false),
			https("wa-media", "Photos, videos & voice notes", "https://mmg.whatsapp.net/", true),
			https("wa-web", "WhatsApp Web", "https://web.whatsapp.com/", false),
			udp("wa-calls", "Calls (UDP)", "stun.l.google.com", 19302),
		}},
		{ID: "telegram", Name: "Telegram", Category: "chat", Tier: 1, Checks: []probe.AppCheck{
			tcp("tg-dc2", "Messages (data centre 2)", "149.154.167.51", 443, true),
			tcp("tg-dc4", "Messages & media (data centre 4)", "149.154.167.91", 443, false),
			tcp("tg-dc5", "Messages & media (data centre 5, Asia)", "91.108.56.130", 443, false),
			tcp("tg-dc1", "Media (data centre 1)", "149.154.175.50", 443, false),
			https("tg-web", "Telegram Web", "https://web.telegram.org/", false),
			https("tg-cdn", "Channel media (CDN)", "https://telegram.org/", false),
		}},
		{ID: "messenger", Name: "Messenger & Facebook", Category: "chat", Tier: 2, Checks: []probe.AppCheck{
			tls("fb-chat", "Messages", "edge-chat.facebook.com", 443, true),
			https("fb-web", "Facebook", "https://www.facebook.com/", true),
			https("fb-media", "Photos & videos (CDN)", "https://static.xx.fbcdn.net/", true),
		}},
		{ID: "instagram", Name: "Instagram", Category: "social", Tier: 2, Checks: []probe.AppCheck{
			https("ig-api", "Feed & messages", "https://i.instagram.com/", true),
			https("ig-media", "Photos & reels (CDN)", "https://scontent.cdninstagram.com/", true),
		}},
		{ID: "youtube", Name: "YouTube", Category: "video", Tier: 1, Checks: []probe.AppCheck{
			https("yt-web", "Website & app", "https://www.youtube.com/generate_204", true),
			https("yt-video", "Video streaming (Google video CDN)", "https://redirector.googlevideo.com/report_mapping", true),
			https("yt-img", "Thumbnails", "https://i.ytimg.com/generate_204", false),
		}},
		{ID: "netflix", Name: "Netflix", Category: "video", Tier: 3, Checks: []probe.AppCheck{
			https("nf-web", "Website & app", "https://www.netflix.com/", true),
			https("nf-api", "Streaming (Open Connect)", "https://api.fast.com/", true),
		}},
		{ID: "zoom", Name: "Zoom", Category: "voice", Tier: 2, StatusPage: "https://status.zoom.us", Checks: []probe.AppCheck{
			https("zoom-web", "Sign in & meetings", "https://zoom.us/", true),
			tls("zoom-mmr", "Meeting servers", "zoom.us", 443, true),
		}},
		{ID: "meet", Name: "Google Meet", Category: "voice", Tier: 2, Checks: []probe.AppCheck{
			https("meet-web", "Join meetings", "https://meet.google.com/", true),
			udp("meet-media", "Audio & video (UDP)", "stun.l.google.com", 19302),
		}},
		{ID: "teams", Name: "Microsoft Teams", Category: "work", Tier: 2, Checks: []probe.AppCheck{
			https("teams-web", "Sign in & chat", "https://teams.microsoft.com/", true),
			udp("teams-media", "Calls & meetings (UDP relay)", "worldaz.relay.teams.microsoft.com", 3478),
		}},
		{ID: "m365", Name: "Microsoft 365", Category: "work", Tier: 2, Checks: []probe.AppCheck{
			https("m365-outlook", "Outlook mail", "https://outlook.office365.com/", true),
			https("m365-login", "Microsoft sign-in", "https://login.microsoftonline.com/", true),
			https("m365-onedrive", "OneDrive & SharePoint", "https://onedrive.live.com/", false),
		}},
		{ID: "google", Name: "Google Workspace", Category: "work", Tier: 2, Checks: []probe.AppCheck{
			https("g-gmail", "Gmail", "https://mail.google.com/", true),
			https("g-drive", "Drive & Docs", "https://drive.google.com/", true),
			https("g-login", "Google sign-in", "https://accounts.google.com/", true),
		}},
		{ID: "slack", Name: "Slack", Category: "work", Tier: 3, Checks: []probe.AppCheck{
			https("slack-api", "Messages", "https://slack.com/api/api.test", true),
			tls("slack-wss", "Live updates", "wss-primary.slack.com", 443, true),
		}},
		{ID: "github", Name: "GitHub", Category: "work", Tier: 3, StatusPage: "https://www.githubstatus.com", Checks: []probe.AppCheck{
			https("gh-web", "Website & API", "https://api.github.com/", true),
			tls("gh-git", "git over HTTPS", "github.com", 443, true),
			tcp("gh-ssh", "git over SSH", "github.com", 22, false),
		}},
		{ID: "chatgpt", Name: "ChatGPT", Category: "ai", Tier: 3, Checks: []probe.AppCheck{
			https("gpt-web", "Website & app", "https://chatgpt.com/", true),
			https("gpt-api", "API", "https://api.openai.com/v1/models", false),
		}},
		{ID: "claude", Name: "Claude", Category: "ai", Tier: 3, StatusPage: "https://status.claude.com", Checks: []probe.AppCheck{
			https("claude-web", "Website & app", "https://claude.ai/", true),
			https("claude-api", "API", "https://api.anthropic.com/", false),
		}},
		{ID: "steam", Name: "Steam", Category: "games", Tier: 2, Checks: []probe.AppCheck{
			https("steam-store", "Store & login", "https://store.steampowered.com/", true),
			https("steam-api", "Friends & matchmaking (API)", "https://api.steampowered.com/", true),
			https("steam-cdn", "Downloads (CDN)", "https://steamcdn-a.akamaihd.net/", false),
		}},
		{ID: "spotify", Name: "Spotify", Category: "video", Tier: 4, Checks: []probe.AppCheck{
			https("sp-web", "App & login", "https://open.spotify.com/", true),
			https("sp-ap", "Playback servers", "https://apresolve.spotify.com/", true),
		}},
		{ID: "twitch", Name: "Twitch", Category: "video", Tier: 3, Checks: []probe.AppCheck{
			https("tw-web", "Watch", "https://www.twitch.tv/", true),
			tls("tw-ingest", "Go live (ingest)", "ingest.global-contribute.live-video.net", 443, false),
		}},
		{ID: "tiktok", Name: "TikTok", Category: "social", Tier: 4, Checks: []probe.AppCheck{
			https("tt-web", "App & feed", "https://www.tiktok.com/", true),
		}},
		{ID: "x", Name: "X (Twitter)", Category: "social", Tier: 4, Checks: []probe.AppCheck{
			https("x-web", "Timeline", "https://x.com/", true),
			https("x-media", "Images & video", "https://pbs.twimg.com/", true),
		}},
		{ID: "reddit", Name: "Reddit", Category: "social", Tier: 4, StatusPage: "https://www.redditstatus.com", Checks: []probe.AppCheck{
			https("rd-web", "Website & app", "https://www.reddit.com/", true),
			https("rd-media", "Images & video", "https://i.redd.it/", false),
		}},
		{ID: "cloudflare", Name: "Cloudflare (sites behind it)", Category: "work", Tier: 3, StatusPage: "https://www.cloudflarestatus.com", Checks: []probe.AppCheck{
			https("cf-trace", "Cloudflare network", "https://www.cloudflare.com/cdn-cgi/trace", true),
		}},
	}
}

func appByID(id string) *App {
	for _, a := range appCatalogue() {
		if a.ID == id {
			a := a
			return &a
		}
	}
	return nil
}
