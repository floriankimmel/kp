package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/test.kdbx: KDBX 4 (Argon2) made by keepassxc-cli, password "testpw".
// Entries: Dup (root), Private/GitHub (florian / hunter2), Private/Dup.
func fixture(t *testing.T) []Entry {
	t.Helper()
	e, err := openDB("testdata/test.kdbx", "testpw")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestOpenDB(t *testing.T) {
	e, err := findEntry(fixture(t), "github")
	if err != nil {
		t.Fatal(err)
	}
	if e.Group != "Private" {
		t.Errorf("group = %q", e.Group)
	}
	for f, want := range map[string]string{"password": "hunter2", "username": "florian", "url": "https://github.com"} {
		if got, _ := e.field(f); got != want {
			t.Errorf("%s = %q, want %q", f, got, want)
		}
	}
	if _, err := e.field("otp"); err == nil {
		t.Error("otp on entry without OTP should fail")
	}
}

func TestOpenDBWrongPassword(t *testing.T) {
	if _, err := openDB("testdata/test.kdbx", "nope"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestFindEntryAmbiguousAndByID(t *testing.T) {
	entries := fixture(t)
	_, err := findEntry(entries, "Dup")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("want ambiguous error, got %v", err)
	}
	var id string
	for _, e := range entries {
		if e.Title == "Dup" && e.Group == "Private" {
			id = e.UUID
		}
	}
	e, err := findEntry(entries, strings.ToUpper(id))
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := e.field("password"); pw != "other" {
		t.Errorf("by id got %q", pw)
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA1, 8 digits, T=59 → 94287082.
	now = func() time.Time { return time.Unix(59, 0) }
	defer func() { now = time.Now }()
	uri := "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
	if got, _ := totpNow(uri); got != "94287082" {
		t.Errorf("totp = %s", got)
	}
	e := &Entry{Title: "x", Fields: map[string]string{"otp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}
	if got, _ := e.field("totp"); got != "287082" {
		t.Errorf("bare-secret otp = %s", got)
	}
	e = &Entry{Title: "x", Fields: map[string]string{
		"TimeOtp-Secret-Base32": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "TimeOtp-Length": "8",
	}}
	if got, _ := e.field("otp"); got != "94287082" {
		t.Errorf("TimeOtp otp = %s", got)
	}
}

func TestParseRef(t *testing.T) {
	r, err := parseRef("kp://Password/GitHub/password")
	if err != nil || r != (Ref{"Password", "GitHub", "password"}) {
		t.Fatalf("got %+v %v", r, err)
	}
	for _, bad := range []string{"op://a/b/c", "kp://a/b", "kp://a//c", "kp://a/b/c/d"} {
		if _, err := parseRef(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInject(t *testing.T) {
	tpl := "USER={{ kp://P/GitHub/username }}\nPW={{kp://P/GitHub/password}}\nkeep {{ other }}\n"
	if got := refsIn(tpl); len(got) != 2 {
		t.Fatalf("refs = %v", got)
	}
	out, err := inject(tpl, func(r string) (string, error) { return "<" + r + ">", nil })
	if err != nil {
		t.Fatal(err)
	}
	want := "USER=<kp://P/GitHub/username>\nPW=<kp://P/GitHub/password>\nkeep {{ other }}\n"
	if out != want {
		t.Errorf("got %q", out)
	}
}

// Seal/unseal through the real kp-se helper with a test Enclave key
// (KP_SE_TEST_KEY: no biometry requirement, so no Touch ID prompt).
func TestSecureEnclaveRoundTrip(t *testing.T) {
	if _, err := os.Stat("kp-se"); err != nil {
		t.Skip("kp-se not built (make kp-se)")
	}
	t.Setenv("KP_HOME", t.TempDir())
	t.Setenv("KP_SE_TEST_KEY", "1")
	wd, _ := os.Getwd()
	t.Setenv("PATH", wd+":"+os.Getenv("PATH"))
	cfg := &Config{Databases: map[string]string{"A": "a.kdbx", "B": "b.kdbx", "C": "c.kdbx"}}
	if err := sealPassword("A", "pw-a\nwith newline"); err != nil {
		t.Fatal(err)
	}
	if err := sealPassword("B", "pw-b"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(sealedPath("A")); st.Mode().Perm() != 0o600 {
		t.Errorf("sealed file mode %v", st.Mode().Perm())
	}
	got, err := unsealAll(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got["A"] != "pw-a\nwith newline" || got["B"] != "pw-b" || len(got) != 2 {
		t.Errorf("unsealed %q", got)
	}
	blob, _ := os.ReadFile(sealedPath("B"))
	blob[len(blob)-3] ^= 1
	if err := os.WriteFile(sealedPath("B"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := unsealAll(cfg); err == nil {
		t.Error("tampered blob accepted")
	}
}

func TestAttachments(t *testing.T) {
	entries := fixture(t)
	gh, _ := findEntry(entries, "GitHub")
	// raw content that is valid base64 must come back verbatim (KDBX 4)
	if _, b, err := gh.file("b64.key"); err != nil || string(b) != "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=" {
		t.Errorf("b64.key = %q %v", b, err)
	}
	if len(gh.Files) != 3 {
		t.Fatalf("files = %v", gh.Files)
	}
	name, b, err := gh.file("KEY.BIN")
	if err != nil || name != "key.bin" || string(b) != "line1\nbinary\x00\xff\n" {
		t.Fatalf("key.bin = %q %q %v", name, b, err)
	}
	if _, _, err := gh.file(""); err == nil || !strings.Contains(err.Error(), "--file") {
		t.Errorf("several files without name: %v", err)
	}
	var root *Entry
	for i := range entries {
		if entries[i].Title == "Dup" && entries[i].Group == "" {
			root = &entries[i]
		}
	}
	if _, b, err := root.file(""); err != nil || string(b) != "second" {
		t.Errorf("single file = %q %v", b, err)
	}
	if _, _, err := gh.file("nope"); err == nil {
		t.Error("missing attachment accepted")
	}
}
