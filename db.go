package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"
)

// Entry is a flattened, unlocked KeePass entry.
type Entry struct {
	UUID   string            `json:"id"`
	Title  string            `json:"title"`
	Group  string            `json:"group"`
	Tags   []string          `json:"tags,omitempty"`
	Fields map[string]string `json:"fields"`
	Files  []string          `json:"files,omitempty"` // attachment names

	files map[string]func() ([]byte, error)
}

func openDB(path, password string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	db := gokeepasslib.NewDatabase()
	db.Credentials = gokeepasslib.NewPasswordCredentials(password)
	if err := gokeepasslib.NewDecoder(f).Decode(db); err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("unlock %s: %w", path, err)
	}
	var out []Entry
	// The single top group ("Root", "Passwords", the db name) is not part of paths.
	for _, g := range db.Content.Root.Groups {
		walk(db, g, "", true, &out)
	}
	return out, nil
}

func walk(db *gokeepasslib.Database, g gokeepasslib.Group, parent string, top bool, out *[]Entry) {
	if !top && strings.EqualFold(g.Name, "Recycle Bin") {
		return
	}
	path := ""
	if !top {
		path = g.Name
		if parent != "" {
			path = parent + "/" + g.Name
		}
	}
	for _, e := range g.Entries {
		en := Entry{
			UUID:   strings.ToLower(fmt.Sprintf("%x", e.UUID[:])),
			Group:  path,
			Fields: map[string]string{},
			Tags: strings.FieldsFunc(e.Tags, func(r rune) bool {
				return r == ';' || r == ','
			}),
		}
		for _, v := range e.Values {
			en.Fields[v.Key] = v.Value.Content
		}
		en.Title = en.Fields["Title"]
		for _, ref := range e.Binaries {
			ref := ref
			if en.files == nil {
				en.files = map[string]func() ([]byte, error){}
			}
			en.Files = append(en.Files, ref.Name)
			en.files[ref.Name] = func() ([]byte, error) {
				b := db.FindBinary(ref.Value.ID)
				if b == nil {
					return nil, fmt.Errorf("attachment %q: binary %d not found", ref.Name, ref.Value.ID)
				}
				// KDBX 4 stores attachments raw. gokeepasslib's GetContentBytes tries a
				// base64 decode first (for KDBX 3.1), which corrupts KDBX 4 attachments
				// whose raw content happens to be valid base64 (e.g. a base64 key file).
				if db.Header.IsKdbx4() {
					return append([]byte(nil), b.Content...), nil
				}
				return b.GetContentBytes()
			}
		}
		*out = append(*out, en)
	}
	for _, sub := range g.Groups {
		walk(db, sub, path, false, out)
	}
}

// findEntry matches by UUID (hex or base64), then exact title, then title
// case-insensitive. More than one match is an error.
func findEntry(entries []Entry, q string) (*Entry, error) {
	if b, err := base64.StdEncoding.DecodeString(q); err == nil && len(b) == 16 {
		q = fmt.Sprintf("%x", b)
	}
	var hits []*Entry
	for i := range entries {
		if strings.EqualFold(entries[i].UUID, q) {
			return &entries[i], nil
		}
	}
	for _, exact := range []bool{true, false} {
		for i := range entries {
			e := &entries[i]
			if (exact && e.Title == q) || (!exact && strings.EqualFold(e.Title, q)) {
				hits = append(hits, e)
			}
		}
		if len(hits) > 0 {
			break
		}
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("no entry %q", q)
	case 1:
		return hits[0], nil
	}
	var where []string
	for _, h := range hits {
		where = append(where, fmt.Sprintf("%s (%s, id %s)", h.Title, h.Group, h.UUID))
	}
	return nil, fmt.Errorf("entry %q is ambiguous, use the id: %s", q, strings.Join(where, "; "))
}

// Field aliases follow 1Password naming where it differs from KeePass.
var fieldAliases = map[string]string{
	"password": "Password", "credential": "Password",
	"username": "UserName", "user": "UserName",
	"url": "URL", "website": "URL",
	"notes": "Notes", "notesplain": "Notes",
	"title": "Title",
}

// field returns a field value; otp/totp/one-time password yields the current code.
func (e *Entry) field(name string) (string, error) {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "otp", "totp", "one-time password", "one-time-password":
		uri := e.otpURI()
		if uri == "" {
			return "", fmt.Errorf("entry %q has no OTP", e.Title)
		}
		return totpNow(uri)
	case "otp-uri", "totp-uri":
		if uri := e.otpURI(); uri != "" {
			return uri, nil
		}
		return "", fmt.Errorf("entry %q has no OTP", e.Title)
	}
	if k, ok := fieldAliases[low]; ok {
		return e.Fields[k], nil
	}
	for k, v := range e.Fields {
		if strings.EqualFold(k, name) {
			return v, nil
		}
	}
	return "", fmt.Errorf("entry %q has no field %q (fields: %s)", e.Title, name, strings.Join(e.fieldNames(), ", "))
}

// otpURI covers Strongbox/KeePassXC ("otp") and the KeePass 2.47+ TimeOtp-* fields.
func (e *Entry) otpURI() string {
	for k, v := range e.Fields {
		if strings.EqualFold(k, "otp") && v != "" {
			if !strings.HasPrefix(v, "otpauth://") {
				return "otpauth://totp/x?secret=" + v
			}
			return v
		}
	}
	if s := e.Fields["TimeOtp-Secret-Base32"]; s != "" {
		uri := "otpauth://totp/x?secret=" + s
		if a := e.Fields["TimeOtp-Algorithm"]; a != "" {
			uri += "&algorithm=" + strings.TrimPrefix(strings.ToUpper(a), "HMAC-")
		}
		if d := e.Fields["TimeOtp-Length"]; d != "" {
			uri += "&digits=" + d
		}
		if p := e.Fields["TimeOtp-Period"]; p != "" {
			uri += "&period=" + p
		}
		return uri
	}
	if s := e.Fields["TOTP Seed"]; s != "" {
		return "otpauth://totp/x?secret=" + s
	}
	return ""
}

func (e *Entry) fieldNames() []string {
	var n []string
	for k := range e.Fields {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// file returns an attachment's bytes. Empty name works when there is exactly one.
func (e *Entry) file(name string) (string, []byte, error) {
	if name == "" {
		switch len(e.Files) {
		case 0:
			return "", nil, fmt.Errorf("entry %q has no attachments", e.Title)
		case 1:
			name = e.Files[0]
		default:
			return "", nil, fmt.Errorf("entry %q has %d attachments, pick one with --file: %s", e.Title, len(e.Files), strings.Join(e.Files, ", "))
		}
	}
	for _, n := range e.Files {
		if n == name || strings.EqualFold(n, name) {
			b, err := e.files[n]()
			return n, b, err
		}
	}
	return "", nil, fmt.Errorf("entry %q has no attachment %q (attachments: %s)", e.Title, name, strings.Join(e.Files, ", "))
}
