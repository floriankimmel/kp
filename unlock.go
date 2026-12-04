package main

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// Unlock order for a database's master password:
//  1. running agent (memory only, same uid, until session_ttl)
//  2. Secure Enclave: kp-se unseals all stored passwords with one Touch ID
//     prompt, then an agent is spawned with them
//  3. no stored password / Enclave failed: prompt on the terminal

type unlocker struct {
	cfg      *Config
	unsealed map[string]string // from this process's Touch ID prompt
	sealErr  error
	entries  map[string][]Entry
}

func newUnlocker(cfg *Config) *unlocker {
	return &unlocker{cfg: cfg, entries: map[string][]Entry{}}
}

func (u *unlocker) password(db string) (string, error) {
	if os.Getenv("KP_NO_SESSION") == "" {
		if pw, ok := agentGet(db); ok {
			return pw, nil
		}
	}
	if u.unsealed == nil && u.sealErr == nil {
		u.unsealed, u.sealErr = unsealAll(u.cfg)
		if u.sealErr == nil && os.Getenv("KP_NO_SESSION") == "" {
			if err := spawnAgent(u.unsealed, u.cfg.ttl()); err != nil {
				fmt.Fprintln(os.Stderr, "kp: agent not started:", err)
			}
		}
	}
	if pw, ok := u.unsealed[db]; ok {
		return pw, nil
	}
	why := fmt.Sprintf("no stored password for %s (kp signin %s)", db, db)
	if u.sealErr != nil {
		why = "Secure Enclave unlock failed: " + u.sealErr.Error()
	}
	pw, err := readPassword(fmt.Sprintf("kp: %s\nMaster password for %s: ", why, db))
	if err != nil {
		return "", fmt.Errorf("%s", why)
	}
	return pw, nil
}

// open returns the entries of a database, decrypting it at most once per process.
func (u *unlocker) open(name string) ([]Entry, error) {
	db, err := u.cfg.dbName(name)
	if err != nil {
		return nil, err
	}
	if e, ok := u.entries[db]; ok {
		return e, nil
	}
	pw, err := u.password(db)
	if err != nil {
		return nil, err
	}
	entries, err := openDB(u.cfg.path(db), pw)
	if err != nil {
		return nil, err
	}
	u.entries[db] = entries
	return entries, nil
}

func (u *unlocker) resolve(ref string) (string, error) {
	v, _, err := u.resolveRaw(ref)
	return v, err
}

// resolveRaw resolves a field, or else an attachment of that name (isFile=true).
func (u *unlocker) resolveRaw(ref string) (string, bool, error) {
	r, err := parseRef(ref)
	if err != nil {
		return "", false, err
	}
	entries, err := u.open(r.DB)
	if err != nil {
		return "", false, err
	}
	e, err := findEntry(entries, r.Entry)
	if err != nil {
		return "", false, err
	}
	v, ferr := e.field(r.Field)
	if ferr == nil {
		return v, false, nil
	}
	for _, n := range e.Files {
		if strings.EqualFold(n, r.Field) {
			_, b, err := e.file(n)
			return string(b), true, err
		}
	}
	return "", false, ferr
}

func readPassword(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("no terminal for password prompt: %w", err)
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}
