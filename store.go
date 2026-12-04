package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Master passwords are stored sealed by the Secure Enclave (see se/main.swift):
//
//	~/Library/Application Support/kp/se-key        Enclave key blob (useless off this Mac / without Touch ID)
//	~/Library/Application Support/kp/sealed/<db>   ECIES-sealed master password
//
// KP_HOME overrides the directory (tests).

func kpHome() string {
	if p := os.Getenv("KP_HOME"); p != "" {
		return p
	}
	dir, _ := os.UserConfigDir() // ~/Library/Application Support
	return filepath.Join(dir, "kp")
}

func seKeyPath() string           { return filepath.Join(kpHome(), "se-key") }
func sealedPath(db string) string { return filepath.Join(kpHome(), "sealed", db) }

// helperPath finds kp-se next to the kp binary, else on PATH.
func helperPath() (string, error) {
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			p := filepath.Join(filepath.Dir(real), "kp-se")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	p, err := exec.LookPath("kp-se")
	if err != nil {
		return "", errors.New("kp-se helper not found (install it next to kp: make install)")
	}
	return p, nil
}

func helper(stdin []byte, args ...string) ([]byte, error) {
	h, err := helperPath()
	if err != nil {
		return nil, err
	}
	var out, errb bytes.Buffer
	c := exec.Command(h, args...)
	c.Stdin, c.Stdout, c.Stderr = bytes.NewReader(stdin), &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out.Bytes(), nil
}

func sealPassword(db, pw string) error {
	blob, err := helper([]byte(pw), "seal", seKeyPath())
	if err != nil {
		return err
	}
	p := sealedPath(db)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, bytes.TrimSpace(blob), 0o600)
}

func sealedDBs(cfg *Config) map[string]string {
	out := map[string]string{}
	for _, n := range cfg.names() {
		if b, err := os.ReadFile(sealedPath(n)); err == nil {
			out[n] = string(bytes.TrimSpace(b))
		}
	}
	return out
}

// unsealAll unseals every stored master password with one Touch ID prompt.
func unsealAll(cfg *Config) (map[string]string, error) {
	blobs := sealedDBs(cfg)
	if len(blobs) == 0 {
		return map[string]string{}, nil
	}
	in, _ := json.Marshal(blobs)
	out, err := helper(in, "open", seKeyPath())
	if err != nil {
		return nil, err
	}
	pws := map[string]string{}
	if err := json.Unmarshal(out, &pws); err != nil {
		return nil, fmt.Errorf("kp-se output: %w", err)
	}
	return pws, nil
}

// removeLegacyKeychainItem deletes the pre-Enclave login-Keychain copy, if any.
func removeLegacyKeychainItem(db string) {
	_ = exec.Command("/usr/bin/security", "delete-generic-password", "-s", "kp", "-a", db).Run()
}
