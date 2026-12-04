package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var now = time.Now

// totpNow computes the RFC 6238 code for an otpauth:// URI.
func totpNow(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", fmt.Errorf("bad otp uri: %w", err)
	}
	q := u.Query()
	secret := strings.ToUpper(strings.ReplaceAll(q.Get("secret"), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("bad otp secret")
	}
	digits, period := 6, int64(30)
	if d, err := strconv.Atoi(q.Get("digits")); err == nil && d >= 6 && d <= 10 {
		digits = d
	}
	if p, err := strconv.ParseInt(q.Get("period"), 10, 64); err == nil && p > 0 {
		period = p
	}
	var h func() hash.Hash = sha1.New
	switch strings.ToUpper(q.Get("algorithm")) {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now().Unix()/period))
	m := hmac.New(h, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod), nil
}
