package main

// Changelog: CHANGELOG.md is embedded in the exe and shown on the "What's new"
// page. After an update the dashboard shows a one-time banner.

import (
	_ "embed"
	"net/http"
	"strings"
)

//go:embed CHANGELOG.md
var changelogMD string

// ChangeGroup is one "### New / Fixed / Changed" list.
type ChangeGroup struct {
	Title string   `json:"title"`
	Items []string `json:"items"`
}

// ChangeVersion is one "## version — date" section.
type ChangeVersion struct {
	Version string        `json:"version"`
	Date    string        `json:"date"`
	Groups  []ChangeGroup `json:"groups"`
}

// parseChangelog reads the small markdown subset CHANGELOG.md uses:
// "## version — date", "### group" and "- item" (items may wrap onto
// indented lines).
func parseChangelog(md string) []ChangeVersion {
	var out []ChangeVersion
	for _, raw := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(raw, " \t")
		switch {
		case strings.HasPrefix(line, "## "):
			v, d, _ := strings.Cut(strings.TrimPrefix(line, "## "), " — ")
			out = append(out, ChangeVersion{Version: strings.TrimSpace(v), Date: strings.TrimSpace(d)})
		case len(out) == 0:
			continue
		case strings.HasPrefix(line, "### "):
			cur := &out[len(out)-1]
			cur.Groups = append(cur.Groups, ChangeGroup{Title: strings.TrimSpace(strings.TrimPrefix(line, "### "))})
		case strings.HasPrefix(line, "- "):
			cur := &out[len(out)-1]
			if len(cur.Groups) == 0 {
				cur.Groups = append(cur.Groups, ChangeGroup{Title: "Changes"})
			}
			g := &cur.Groups[len(cur.Groups)-1]
			g.Items = append(g.Items, strings.TrimSpace(line[2:]))
		case strings.HasPrefix(raw, "  ") && strings.TrimSpace(line) != "":
			cur := &out[len(out)-1]
			if n := len(cur.Groups); n > 0 && len(cur.Groups[n-1].Items) > 0 {
				items := cur.Groups[n-1].Items
				items[len(items)-1] += " " + strings.TrimSpace(line)
			}
		}
	}
	return out
}

// whatsNew returns the version to announce after an update ("" = nothing).
// A fresh install just records the version: there's nothing "new" to it.
func (e *Engine) whatsNew() string {
	seen := e.store.GetMeta("seen_version")
	if seen == "" {
		e.store.SetMeta("seen_version", appVersion)
		return ""
	}
	if seen != appVersion {
		return appVersion
	}
	return ""
}

func (e *Engine) registerChangelogRoutes(api, post func(string, http.HandlerFunc)) {
	api("/api/changelog", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"current": appVersion, "versions": parseChangelog(changelogMD)})
	})
	post("/api/whatsnew/seen", func(w http.ResponseWriter, r *http.Request) {
		e.store.SetMeta("seen_version", appVersion)
		writeJSON(w, map[string]bool{"ok": true})
	})
}
