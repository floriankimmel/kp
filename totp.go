package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var now = time.Now

// totpNow computes the RFC 6238 code for an otpauth:// URI.
func totpNow(uri string) (string, error) {
	code, _, _, err := totpAt(uri)
	return code, err
}

// totpAt also returns the period and the seconds the code stays valid.
func totpAt(uri string) (code string, period, remaining int64, err error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", 0, 0, fmt.Errorf("bad otp uri: %w", err)
	}
	q := u.Query()
	secret := strings.ToUpper(strings.ReplaceAll(q.Get("secret"), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil || len(key) == 0 {
		return "", 0, 0, fmt.Errorf("bad otp secret")
	}
	digits := 6
	period = 30
	if d, err := strconv.Atoi(q.Get("digits")); err == nil && d >= 6 && d <= 10 {
		digits = d
	}
	if p, err := strconv.ParseInt(q.Get("period"), 10, 64); err == nil && p > 0 {
		period = p
	}
	h := sha1.New
	switch strings.ToUpper(q.Get("algorithm")) {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	}
	var msg [8]byte
	t := now().Unix()
	binary.BigEndian.PutUint64(msg[:], uint64(t/period))
	m := hmac.New(h, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%mod), period, period - t%period, nil
}
