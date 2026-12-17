package main

import (
	"sort"

	"github.com/luvariox/network-warden/internal/geo"
)

func countryList() []map[string]string {
	var out []map[string]string
	for code, name := range geo.Countries() {
		out = append(out, map[string]string{"code": code, "name": name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"] < out[j]["name"] })
	return out
}
