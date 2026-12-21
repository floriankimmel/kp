package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The agent holds the session: the unsealed master passwords and, once a
// client asks for entries, the decrypted databases. Both stay in memory only.
// It listens on a unix socket in a 0700 directory and answers only peers with
// our uid. It exits (= locks) after session_ttl without an entry being read,
// when the screen locks, when the Mac sleeps, or on `kp signout`.
//
// A database is decrypted on first use and again when its file changes on
// disk (Strongbox saved, Dropbox synced).
//
// Protocol, one line per connection. <x> arguments are base64.
//
//	PING                       → OK
//	QUIT                       → OK
//	GET <db name>              → OK <password b64> | MISS
//	LIST                       → OK <Listing json>
//	ENTRY <db> <entry>         → OK <EntryView json>
//	FIELD <db> <entry> <field> → OK <value b64>
//	OTP <db> <entry>           → OK <OTPView json>
//	OTPS <page url>            → OK <[]OTPMatch json>, codes for that site
//
// Anything that fails answers "ERR <message>".

func agentSocket() string {
	if p := os.Getenv("KP_AGENT_SOCK"); p != "" {
		return p
	}
	dir, _ := os.UserCacheDir()
	return filepath.Join(dir, "kp", "agent.sock")
}

var errAgentDown = errors.New("agent not running")

// agentRequest sends one line. A long timeout covers the agent decrypting a
// database (the KDF) before it can answer.
func agentRequest(line string, timeout time.Duration) (string, error) {
	c, err := net.DialTimeout("unix", agentSocket(), 300*time.Millisecond)
	if err != nil {
		return "", errAgentDown
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintln(c, line); err != nil {
		return "", errAgentDown
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", errAgentDown // also an agent from an older kp, which hangs up
	}
	return strings.TrimSpace(resp), nil
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	return string(b), err
}

// agentCall runs an entry command and returns the payload after "OK ".
func agentCall(cmd string, args ...string) (string, error) {
	line := cmd
	for _, a := range args {
		line += " " + b64(a)
	}
	resp, err := agentRequest(line, 30*time.Second)
	if err != nil {
		return "", err
	}
	if msg, ok := strings.CutPrefix(resp, "ERR "); ok {
		return "", errors.New(msg)
	}
	if resp == "OK" {
		return "", nil
	}
	payload, ok := strings.CutPrefix(resp, "OK ")
	if !ok {
		return "", errAgentDown
	}
	return payload, nil
}

func agentUp() bool {
	_, err := agentCall("PING")
	return err == nil
}

// agentGet returns the cached password or ok=false.
func agentGet(db string) (string, bool) {
	resp, err := agentRequest("GET "+db, 2*time.Second)
	if err != nil {
		return "", false
	}
	enc, ok := strings.CutPrefix(resp, "OK ")
	if !ok {
		return "", false
	}
	pw, err := unb64(enc)
	return pw, err == nil
}

func agentStop() bool {
	_, err := agentRequest("QUIT", 2*time.Second)
	return err == nil
}

// spawnAgent starts a detached `kp agent` holding pws, and waits until it listens.
func spawnAgent(pws map[string]string, ttl time.Duration) error {
	if ttl <= 0 || len(pws) == 0 {
		return nil
	}
	agentStop()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(exe, "agent", "--ttl", ttl.String())
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	_ = json.NewEncoder(in).Encode(pws)
	in.Close()
	go c.Wait() //nolint:errcheck // detached; reaped if we live long enough
	if err := c.Process.Release(); err != nil {
		return err
	}
	for i := 0; i < 40; i++ {
		if agentUp() {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("agent did not start")
}

type cachedDB struct {
	path    string
	mod     time.Time
	size    int64
	entries []Entry
}

// session is the agent's state. open and config are swapped in tests.
type session struct {
	mu     sync.Mutex
	pws    map[string]string
	dbs    map[string]*cachedDB
	open   func(path, password string) ([]Entry, error)
	config func() (*Config, error)
}

func newSession(pws map[string]string) *session {
	return &session{pws: pws, dbs: map[string]*cachedDB{}, open: openDB, config: loadConfig}
}

// entries returns a database's entries, decrypting on first use and whenever
// the file changed. If a changed file cannot be read (mid-sync), the last
// good copy is served.
func (s *session) entries(cfg *Config, name string) (string, []Entry, error) {
	db, err := cfg.dbName(name)
	if err != nil {
		return "", nil, err
	}
	pw, ok := s.pws[db]
	if !ok {
		return db, nil, fmt.Errorf("no stored password for %s (kp signin %s)", db, db)
	}
	path := cfg.path(db)
	st, err := os.Stat(path)
	c := s.dbs[db]
	if err == nil && c != nil && c.path == path && c.mod.Equal(st.ModTime()) && c.size == st.Size() {
		return db, c.entries, nil
	}
	var entries []Entry
	if err == nil {
		entries, err = s.open(path, pw)
	}
	if err != nil {
		if c != nil && c.path == path {
			return db, c.entries, nil
		}
		return db, nil, err
	}
	s.dbs[db] = &cachedDB{path: path, mod: st.ModTime(), size: st.Size(), entries: entries}
	return db, entries, nil
}

func (s *session) entry(db, q string) (string, *Entry, error) {
	cfg, err := s.config()
	if err != nil {
		return "", nil, err
	}
	db, entries, err := s.entries(cfg, db)
	if err != nil {
		return "", nil, err
	}
	e, err := findEntry(entries, q)
	return db, e, err
}

func (s *session) list() (*Listing, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	l := &Listing{Entries: []Summary{}}
	for _, n := range cfg.names() {
		db, entries, err := s.entries(cfg, n)
		if err != nil {
			if l.Errors == nil {
				l.Errors = map[string]string{}
			}
			l.Errors[n] = err.Error()
			continue
		}
		l.Entries = append(l.Entries, summaries(db, entries)...)
	}
	return l, nil
}

// handle answers one request line. quit asks the agent to exit. used says
// that a secret was handed out, which keeps the session open: pinging,
// listing and asking for codes on a site without any is what search UIs and
// the browser helper do in the background, and does not count.
func (s *session) handle(line string) (resp string, quit, used bool) {
	cmd, rest, _ := strings.Cut(line, " ")
	switch cmd {
	case "PING":
		return "OK", false, false
	case "QUIT":
		return "OK", true, false
	case "GET":
		s.mu.Lock()
		pw, ok := s.pws[rest]
		s.mu.Unlock()
		if !ok {
			return "MISS", false, false
		}
		return "OK " + b64(pw), false, true
	}
	var args []string
	for _, a := range strings.Fields(rest) {
		v, err := unb64(a)
		if err != nil {
			return "ERR bad argument", false, false
		}
		args = append(args, v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := s.command(cmd, args)
	if err != nil {
		return "ERR " + strings.ReplaceAll(err.Error(), "\n", " "), false, false
	}
	return "OK " + out, false, cmd != "LIST" && out != "[]"
}

// codes collects the one-time codes of every unlocked database for a page.
func (s *session) codes(page string) ([]OTPMatch, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	var all []Entry
	for _, n := range cfg.names() {
		if _, entries, err := s.entries(cfg, n); err == nil {
			all = append(all, entries...)
		}
	}
	return otpMatches(all, page)
}

func (s *session) command(cmd string, args []string) (string, error) {
	asJSON := func(v any, err error) (string, error) {
		if err != nil {
			return "", err
		}
		b, err := json.Marshal(v)
		return string(b), err
	}
	want := map[string]int{"LIST": 0, "OTPS": 1, "ENTRY": 2, "OTP": 2, "FIELD": 3}
	n, ok := want[cmd]
	if !ok || n != len(args) {
		return "", fmt.Errorf("bad request %q", cmd)
	}
	switch cmd {
	case "LIST":
		return asJSON(s.list())
	case "OTPS":
		return asJSON(s.codes(args[0]))
	}
	db, e, err := s.entry(args[0], args[1])
	if err != nil {
		return "", err
	}
	switch cmd {
	case "ENTRY":
		return asJSON(e.view(db), nil)
	case "OTP":
		if e.otpURI() == "" {
			return "", fmt.Errorf("entry %q has no OTP", e.Title)
		}
		return asJSON(e.otpView())
	}
	v, err := e.field(args[2])
	return b64(v), err
}

// serve answers requests until QUIT, the idle TTL, or stop is closed.
func (s *session) serve(l net.Listener, ttl time.Duration, stop <-chan struct{}) {
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done); l.Close() }) }
	idle := time.AfterFunc(ttl, finish)
	go func() {
		select {
		case <-stop:
			finish()
		case <-done:
		}
	}()
	uid := os.Getuid()
	for {
		c, err := l.Accept()
		if err != nil {
			finish()
			return
		}
		go func() {
			defer c.Close()
			if !peerIsUs(c.(*net.UnixConn), uid) {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			resp, quit, used := s.handle(strings.TrimSpace(line))
			if used {
				idle.Reset(ttl)
			}
			fmt.Fprintln(c, resp)
			if quit {
				finish()
			}
		}()
	}
}

func agentCmd(args []string) error {
	if len(args) != 2 || args[0] != "--ttl" {
		return errors.New("internal: kp agent --ttl <d>")
	}
	ttl, err := time.ParseDuration(args[1])
	if err != nil {
		return err
	}
	pws := map[string]string{}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&pws); err != nil {
		return err
	}
	sock := agentSocket()
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(sock), 0o700)
	_ = os.Remove(sock)
	old := unix.Umask(0o177)
	l, err := net.Listen("unix", sock)
	unix.Umask(old)
	if err != nil {
		return err
	}
	newSession(pws).serve(l, ttl, lockSignal())
	os.Remove(sock)
	return nil
}

// lockSignal closes when the screen locks or the Mac slept. Sleep shows as a
// jump of the wall clock between two ticks.
func lockSignal() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		const tick = 5 * time.Second
		last := time.Now().Unix()
		for {
			time.Sleep(tick)
			t := time.Now().Unix()
			if t-last > int64(6*tick/time.Second) || screenLocked() {
				close(ch)
				return
			}
			last = t
		}
	}()
	return ch
}

func peerIsUs(c *net.UnixConn, uid int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	_ = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		ok = err == nil && int(cred.Uid) == uid
	})
	return ok
}
