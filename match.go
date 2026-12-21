package main

import (
	"errors"
	"net"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// OTPMatch is what a web page's helper gets for its own site: the current
// code, and enough to tell two accounts apart. Never the OTP secret.
type OTPMatch struct {
	Title     string `json:"title"`
	Username  string `json:"username,omitempty"`
	Code      string `json:"code"`
	Remaining int64  `json:"remaining"` // seconds the code stays valid
}

// siteOf returns the host of a URL and its registrable domain
// ("login.example.co.uk" → "example.co.uk"). For hosts without one (IP
// addresses, localhost) the site is the host itself.
func siteOf(raw string) (host, site string, ok bool) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", "", false
	}
	if net.ParseIP(host) != nil {
		return host, host, true
	}
	site, err = publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		site = host
	}
	return host, site, true
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// otpMatches returns the codes of the entries that belong to the page: same
// registrable domain, entries for the exact host first. A page that is not
// https (other than on this machine) gets nothing.
func otpMatches(entries []Entry, page string) ([]OTPMatch, error) {
	u, err := url.Parse(page)
	if err != nil {
		return nil, errors.New("bad page url")
	}
	host, site, ok := siteOf(page)
	if !ok || (u.Scheme != "https" && !isLoopback(host)) {
		return nil, errors.New("codes are only filled on https pages")
	}
	type hit struct {
		m     OTPMatch
		exact bool
	}
	var hits []hit
	for i := range entries {
		e := &entries[i]
		if e.otpURI() == "" {
			continue
		}
		s := e.summary("")
		found, exact := false, false
		for _, raw := range append([]string{s.URL}, s.URLs...) {
			h, st, ok := siteOf(raw)
			if raw == "" || !ok || st != site {
				continue
			}
			found, exact = true, exact || h == host
		}
		if !found {
			continue
		}
		v, err := e.otpView()
		if err != nil {
			continue
		}
		hits = append(hits, hit{OTPMatch{e.Title, s.Username, v.Code, v.Remaining}, exact})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].exact != hits[j].exact {
			return hits[i].exact
		}
		return strings.ToLower(hits[i].m.Title) < strings.ToLower(hits[j].m.Title)
	})
	out := make([]OTPMatch, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.m)
	}
	return out, nil
}
