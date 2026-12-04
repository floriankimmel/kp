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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The agent keeps unsealed master passwords in memory for session_ttl so
// consecutive kp calls need one Touch ID prompt, not one each. It listens on
// a unix socket in a 0700 directory and answers only peers with our uid.
// It exits at the TTL (absolute, not sliding) or on `kp signout`.
//
// Protocol (one line per connection): "GET <db>" → "OK <base64>" | "MISS";
// "QUIT" → "OK".

func agentSocket() string {
	if p := os.Getenv("KP_AGENT_SOCK"); p != "" {
		return p
	}
	dir, _ := os.UserCacheDir()
	return filepath.Join(dir, "kp", "agent.sock")
}

func agentRequest(line string) (string, error) {
	c, err := net.DialTimeout("unix", agentSocket(), 300*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintln(c, line); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(resp), err
}

// agentGet returns the cached password or ok=false.
func agentGet(db string) (string, bool) {
	resp, err := agentRequest("GET " + db)
	if err != nil {
		return "", false
	}
	b64, ok := strings.CutPrefix(resp, "OK ")
	if !ok {
		return "", false
	}
	pw, err := base64.StdEncoding.DecodeString(b64)
	return string(pw), err == nil
}

func agentStop() bool {
	_, err := agentRequest("QUIT")
	return err == nil
}

// spawnAgent starts a detached `kp agent` holding pws for ttl.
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
	return c.Process.Release()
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
	cleanup := func() { l.Close(); os.Remove(sock); os.Exit(0) }
	time.AfterFunc(ttl, cleanup)
	uid := os.Getuid()
	for {
		c, err := l.Accept()
		if err != nil {
			return nil
		}
		if !peerIsUs(c.(*net.UnixConn), uid) {
			c.Close()
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		line = strings.TrimSpace(line)
		switch {
		case line == "QUIT":
			fmt.Fprintln(c, "OK")
			c.Close()
			cleanup()
		case strings.HasPrefix(line, "GET "):
			if pw, ok := pws[strings.TrimPrefix(line, "GET ")]; ok {
				fmt.Fprintln(c, "OK "+base64.StdEncoding.EncodeToString([]byte(pw)))
			} else {
				fmt.Fprintln(c, "MISS")
			}
		}
		c.Close()
	}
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
