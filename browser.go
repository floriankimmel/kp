package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Browser helper: kp as a Chromium native messaging host. The browser starts
// `kp chrome-extension://<id>/` for the extension in browser-extension/, and
// the two exchange JSON messages with a 4-byte length prefix on stdin/stdout.
//
// The only thing the browser can ask for is the current one-time code of the
// entries that belong to a page's site. It never gets an OTP secret, a
// password or the list of entries, and nothing for a page that is not https.

const (
	hostName = "com.fkimmel.kp"
	// extensionID follows from the "key" in browser-extension/manifest.json.
	extensionID = "bgimpodifgdgfmgbalmgablebildocme"
	// The browser accepts at most 1 MB from a host; requests are tiny.
	maxHostMessage = 1 << 20
)

type hostRequest struct {
	Type string `json:"type"` // "otp"
	URL  string `json:"url"`
	// Prompt allows a Touch ID prompt. The extension sets it only when the
	// user asked for a code; page loads never unlock.
	Prompt bool `json:"prompt"`
}

type hostResponse struct {
	OK      bool       `json:"ok"`
	Locked  bool       `json:"locked,omitempty"`
	Matches []OTPMatch `json:"matches,omitempty"`
	Error   string     `json:"error,omitempty"`
}

func readHostMessage(r io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return nil, err
	}
	if n > maxHostMessage {
		return nil, errors.New("message too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeHostMessage(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// answer serves one request from the session. It decrypts nothing itself, so
// the helper only works with a session (session_ttl > 0).
func (u *unlocker) answer(req hostRequest) hostResponse {
	if req.Type != "otp" {
		return hostResponse{Error: "unknown request"}
	}
	if !u.sessionOn() {
		return hostResponse{Error: "the browser helper needs a session (session_ttl > 0, KP_NO_SESSION unset)"}
	}
	if !agentUp() {
		if !req.Prompt {
			return hostResponse{Locked: true}
		}
		if !u.session() {
			why := "no stored password (kp signin <db>)"
			if u.sealErr != nil {
				why = "unlock failed: " + u.sealErr.Error()
			}
			return hostResponse{Locked: true, Error: why}
		}
	}
	out, err := agentCall("OTPS", req.URL)
	if err == errAgentDown {
		return hostResponse{Locked: true}
	}
	if err != nil {
		return hostResponse{Error: err.Error()}
	}
	var m []OTPMatch
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		return hostResponse{Error: "bad agent answer"}
	}
	return hostResponse{OK: true, Matches: m}
}

// hostCmd answers messages until the browser closes the pipe.
func hostCmd(u *unlocker, in io.Reader, out io.Writer) error {
	for {
		raw, err := readHostMessage(in)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var req hostRequest
		resp := hostResponse{Error: "bad request"}
		if json.Unmarshal(raw, &req) == nil {
			resp = u.answer(req)
		}
		if err := writeHostMessage(out, resp); err != nil {
			return err
		}
	}
}

// hostDirs are the per-user native messaging folders of the supported
// browsers, relative to ~/Library/Application Support. Helium is a Chromium
// build; which of its two candidates it reads is not documented, so both get
// the manifest.
var hostDirs = map[string][]string{
	"helium": {"net.imput.helium/NativeMessagingHosts", "Chromium/NativeMessagingHosts"},
	"chrome": {"Google/Chrome/NativeMessagingHosts"},
}

func browserCmd(args []string) error {
	const usage = "usage: kp browser install|uninstall [helium|chrome]"
	if len(args) == 0 || len(args) > 2 || (args[0] != "install" && args[0] != "uninstall") {
		return errors.New(usage)
	}
	browser := "helium"
	if len(args) == 2 {
		browser = strings.ToLower(args[1])
	}
	dirs, ok := hostDirs[browser]
	if !ok {
		return errors.New(usage)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"name":            hostName,
		"description":     "kp: one-time codes from KeePass",
		"path":            exe,
		"type":            "stdio",
		"allowed_origins": []string{"chrome-extension://" + extensionID + "/"},
	}, "", "  ")
	for _, d := range dirs {
		p := filepath.Join(base, d, hostName+".json")
		if args[0] == "uninstall" {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
			fmt.Println("removed", p)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, append(manifest, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Println("wrote", p)
	}
	return nil
}
