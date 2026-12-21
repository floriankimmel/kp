package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func otpEntry(title, user string, urls ...string) Entry {
	e := Entry{Title: title, Fields: map[string]string{
		"Title": title, "UserName": user, "otp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	}}
	for i, u := range urls {
		if i == 0 {
			e.Fields["URL"] = u
		} else {
			e.Fields["KP2A_URL_"+string(rune('0'+i))] = u
		}
	}
	return e
}

func TestSummaryExtraURLs(t *testing.T) {
	e := Entry{Fields: map[string]string{
		"URL": "https://a.example", "KP2A_URL_1": "https://b.example",
		"URL-website-2": "https://c.example", "URLs": "x", "Notes": "https://d.example",
	}}
	got := strings.Join(e.summary("db").URLs, " ")
	if got != "https://b.example https://c.example" {
		t.Errorf("extra URLs = %q", got)
	}
}

func TestSiteOf(t *testing.T) {
	for raw, want := range map[string][2]string{
		"https://login.example.co.uk/x?y": {"login.example.co.uk", "example.co.uk"},
		"Example.com":                     {"example.com", "example.com"},
		"https://user.github.io":          {"user.github.io", "user.github.io"},
		"http://127.0.0.1:8080/":          {"127.0.0.1", "127.0.0.1"},
		"http://localhost:3000":           {"localhost", "localhost"},
	} {
		h, s, ok := siteOf(raw)
		if !ok || h != want[0] || s != want[1] {
			t.Errorf("siteOf(%q) = %q %q %v", raw, h, s, ok)
		}
	}
	for _, bad := range []string{"", "androidapp://com.example", "ftp://example.com", "https://"} {
		if _, _, ok := siteOf(bad); ok {
			t.Errorf("siteOf(%q) accepted", bad)
		}
	}
}

func TestOTPMatches(t *testing.T) {
	now = func() time.Time { return time.Unix(59, 0) }
	defer func() { now = time.Now }()
	noOTP := Entry{Title: "NoOTP", Fields: map[string]string{"URL": "https://example.com"}}
	entries := []Entry{
		otpEntry("Zeta", "z", "https://example.com/login"),
		otpEntry("Exact", "e", "accounts.example.com"),
		otpEntry("Extra", "x", "https://other.org", "https://sso.example.com"),
		otpEntry("Lookalike", "l", "https://example.com.evil.net"),
		otpEntry("Suffix", "s", "https://notexample.com"),
		otpEntry("NoURL", "n"),
		noOTP,
	}
	m, err := otpMatches(entries, "https://accounts.example.com/2fa")
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, x := range m {
		titles = append(titles, x.Title)
	}
	if got := strings.Join(titles, ","); got != "Exact,Extra,Zeta" {
		t.Fatalf("matches = %s", got)
	}
	if m[0].Code != "287082" || m[0].Remaining != 1 || m[0].Username != "e" {
		t.Errorf("match = %+v", m[0])
	}
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), "GEZDGNBV") {
		t.Error("matches contain the OTP secret")
	}
	if m, _ := otpMatches(entries, "https://example.com.evil.net/"); len(m) != 1 || m[0].Title != "Lookalike" {
		t.Errorf("look-alike domain got %+v", m)
	}
	if m, _ := otpMatches(entries, "https://unrelated.dev/"); len(m) != 0 {
		t.Errorf("unrelated site got %+v", m)
	}
	for _, page := range []string{"http://example.com/", "file:///tmp/x.html", "chrome://settings", "::"} {
		if m, err := otpMatches(entries, page); err == nil || len(m) != 0 {
			t.Errorf("%q: %+v %v", page, m, err)
		}
	}
	local := []Entry{otpEntry("Dev", "d", "http://localhost:3000")}
	if m, err := otpMatches(local, "http://localhost:8080/login"); err != nil || len(m) != 1 {
		t.Errorf("localhost: %+v %v", m, err)
	}
}

func hostExchange(t *testing.T, u *unlocker, reqs ...string) []hostResponse {
	t.Helper()
	var in, out bytes.Buffer
	for _, r := range reqs {
		_ = binary.Write(&in, binary.LittleEndian, uint32(len(r)))
		in.WriteString(r)
	}
	if err := hostCmd(u, &in, &out); err != nil {
		t.Fatal(err)
	}
	var resps []hostResponse
	for out.Len() > 0 {
		raw, err := readHostMessage(&out)
		if err != nil {
			t.Fatal(err)
		}
		var r hostResponse
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		resps = append(resps, r)
	}
	return resps
}

func TestHostLockedWithoutPrompt(t *testing.T) {
	t.Setenv("KP_AGENT_SOCK", "/tmp/kp-no-such-agent.sock")
	u := newUnlocker(&Config{Databases: map[string]string{"T": "testdata/test.kdbx"}})
	r := hostExchange(t, u, `{"type":"otp","url":"https://github.com/"}`, `{"type":"dump"}`, `not json`)
	if len(r) != 3 || !r[0].Locked || r[0].OK || r[1].Error == "" || r[2].Error == "" {
		t.Fatalf("responses = %+v", r)
	}
}

func TestHostServesCodesFromSession(t *testing.T) {
	startAgent(t, time.Minute) // fixture has no OTP entries: a site match yields none
	u := newUnlocker(&Config{Databases: map[string]string{"T": "testdata/test.kdbx"}})
	r := hostExchange(t, u,
		`{"type":"otp","url":"https://github.com/login"}`,
		`{"type":"otp","url":"http://github.com/login"}`)
	if !r[0].OK || len(r[0].Matches) != 0 || r[0].Locked {
		t.Errorf("https = %+v", r[0])
	}
	if r[1].OK || r[1].Error == "" {
		t.Errorf("http = %+v", r[1])
	}
}

func TestHostMessageTooLarge(t *testing.T) {
	if _, err := readHostMessage(bytes.NewReader([]byte{0, 0, 0x20, 0})); err == nil {
		t.Error("2 MB message accepted")
	}
}
