package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startAgent serves a session for a copy of the fixture database "T" on a
// socket of its own. It returns the database path, an open counter and a
// channel that closes when the agent has exited.
func startAgent(t *testing.T, ttl time.Duration) (string, *atomic.Int32, <-chan struct{}) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kp") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	db := filepath.Join(dir, "t.kdbx")
	raw, err := os.ReadFile("testdata/test.kdbx")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KP_AGENT_SOCK", filepath.Join(dir, "a.sock"))
	l, err := net.Listen("unix", agentSocket())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Databases: map[string]string{"T": db, "NoPw": db}}
	opens := &atomic.Int32{}
	s := newSession(map[string]string{"T": "testpw"})
	s.config = func() (*Config, error) { return cfg, nil }
	s.open = func(p, pw string) ([]Entry, error) { opens.Add(1); return openDB(p, pw) }
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { s.serve(l, ttl, stop); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			close(stop)
			<-done
		}
	})
	return db, opens, done
}

func TestAgentListHasNoSecrets(t *testing.T) {
	startAgent(t, time.Minute)
	out, err := agentCall("LIST")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "hunter2") {
		t.Fatal("listing contains a password")
	}
	var l Listing
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 3 || l.Errors["NoPw"] == "" || l.Locked {
		t.Fatalf("listing = %+v", l)
	}
	var gh Summary
	for _, e := range l.Entries {
		if e.Title == "GitHub" {
			gh = e
		}
	}
	if gh.DB != "T" || gh.Username != "florian" || gh.URL != "https://github.com" || gh.Group != "Private" || gh.HasOTP {
		t.Errorf("summary = %+v", gh)
	}
}

func TestAgentFieldEntryOTP(t *testing.T) {
	_, opens, _ := startAgent(t, time.Minute)
	enc, err := agentCall("FIELD", "t", "github", "password")
	if pw, _ := unb64(enc); err != nil || pw != "hunter2" {
		t.Fatalf("field = %q %v", pw, err)
	}
	out, err := agentCall("ENTRY", "T", "GitHub")
	if err != nil || strings.Contains(out, "hunter2") {
		t.Fatalf("entry view = %s %v", out, err)
	}
	var v EntryView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	if v.Fields[0].Name != "UserName" || v.Fields[0].Value != "florian" ||
		v.Fields[1].Name != "Password" || !v.Fields[1].Protected || v.OTP != nil {
		t.Errorf("view = %+v", v)
	}
	for _, bad := range [][]string{
		{"OTP", "T", "GitHub"}, {"FIELD", "T", "Dup", "password"},
		{"FIELD", "T", "nope", "password"}, {"FIELD", "NoPw", "GitHub", "password"},
		{"FIELD", "T", "GitHub"}, {"BOGUS"},
	} {
		if _, err := agentCall(bad[0], bad[1:]...); err == nil || err == errAgentDown {
			t.Errorf("%v: err = %v", bad, err)
		}
	}
	if pw, ok := agentGet("T"); !ok || pw != "testpw" {
		t.Errorf("GET = %q %v", pw, ok)
	}
	if _, ok := agentGet("NoPw"); ok {
		t.Error("GET for a database without password")
	}
	if n := opens.Load(); n != 1 {
		t.Errorf("database decrypted %d times, want 1", n)
	}
}

func TestAgentReloadsChangedFile(t *testing.T) {
	db, opens, _ := startAgent(t, time.Minute)
	if _, err := agentCall("LIST"); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(db, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := agentCall("LIST"); err != nil || opens.Load() != 2 {
		t.Fatalf("after touch: opens = %d, err = %v", opens.Load(), err)
	}
	// A file that cannot be decrypted (half-synced) keeps the last good copy.
	if err := os.WriteFile(db, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	enc, err := agentCall("FIELD", "T", "GitHub", "username")
	if v, _ := unb64(enc); err != nil || v != "florian" {
		t.Errorf("stale read = %q %v", v, err)
	}
}

func TestAgentIdleLockAndQuit(t *testing.T) {
	_, _, done := startAgent(t, 400*time.Millisecond)
	// Reading an entry keeps the session open; pinging and listing do not.
	time.Sleep(250 * time.Millisecond)
	if _, err := agentCall("FIELD", "T", "GitHub", "username"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if !agentUp() {
		t.Fatal("agent locked although an entry was just read")
	}
	if _, err := agentCall("LIST"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not lock when idle")
	}
	if agentUp() {
		t.Error("agent answers after locking")
	}

	_, _, done = startAgent(t, time.Minute)
	if !agentStop() {
		t.Fatal("QUIT failed")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not exit on QUIT")
	}
}

func TestListAllLockedWithoutPrompt(t *testing.T) {
	t.Setenv("KP_AGENT_SOCK", "/tmp/kp-no-such-agent.sock")
	u := newUnlocker(&Config{Databases: map[string]string{"T": "testdata/test.kdbx"}})
	l, err := u.listAll(false)
	if err != nil || !l.Locked || len(l.Entries) != 0 {
		t.Fatalf("listing = %+v %v", l, err)
	}
}

func TestViewMasksSecretsAndShowsOTP(t *testing.T) {
	now = func() time.Time { return time.Unix(59, 0) }
	defer func() { now = time.Now }()
	e := &Entry{
		UUID: "id", Title: "x",
		Fields: map[string]string{
			"Title": "x", "UserName": "u", "Password": "p", "PIN": "1234", "Note2": "plain",
			"otp": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
		},
	}
	b, _ := json.Marshal(e.view("D"))
	for _, secret := range []string{`"p"`, "1234", "plain", "GEZDGNBV"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("view leaks %s: %s", secret, b)
		}
	}
	v := e.view("D")
	if v.OTP == nil || v.OTP.Code != "94287082" || v.OTP.Remaining != 1 || v.OTP.Period != 30 {
		t.Errorf("otp = %+v", v.OTP)
	}
	if !strings.Contains(string(b), `"value":"u"`) || !e.summary("D").HasOTP {
		t.Errorf("view = %s", b)
	}
}
