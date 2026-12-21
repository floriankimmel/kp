// kp: a small 1Password-CLI-style reader for KeePass (.kdbx) databases,
// e.g. the ones Strongbox opens. Read-only by design: writes stay in Strongbox.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

const usage = `kp — read secrets from KeePass databases (1Password CLI style)

Usage:
  kp read <kp://db/entry/field>         print one field (otp → current TOTP code)
  kp item get <entry> [--db D] [--field F] [--json [--masked]]
                                         --masked: values only for username and URL, OTP as current code
  kp item list [--db D] [--json]
  kp item list --all [--json] [--no-prompt]
                                         every database, no secrets (for search UIs);
                                         --no-prompt reports a locked session, no Touch ID
  kp run [--no-masking] -- <cmd> [args]  run cmd; env values kp://… replaced
  kp inject [-i in] [-o out]            replace {{ kp://… }} in a template
  kp document get <entry> [--db D] [--file NAME] [--out-file PATH] [--force]
                                         write an attachment (stdout by default)
  kp signin <db>                         seal the db password with the Secure Enclave
  kp signout [<db>|--all]                stop the agent (+ remove sealed password)
  kp databases                           list configured databases
  kp browser install|uninstall [helium|chrome]
                                         register kp as the helper of the browser
                                         extension in browser-extension/ (one-time codes)

Config: ~/.config/kp/config.toml (KP_CONFIG). Unlock: Touch ID releases the
Secure Enclave key; an in-memory agent then holds the session until nothing was
read for session_ttl (default 10m), the screen locks or the Mac sleeps.
KP_NO_SESSION=1 skips the agent.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kp:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return nil
	}
	if args[0] == "agent" {
		return agentCmd(args[1:])
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	u := newUnlocker(cfg)
	if strings.HasPrefix(args[0], "chrome-extension://") { // started by the browser
		return hostCmd(u, os.Stdin, os.Stdout)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "browser":
		return browserCmd(rest)
	case "read":
		if len(rest) != 1 {
			return errors.New("usage: kp read <kp://db/entry/field>")
		}
		v, isFile, err := u.resolveRaw(rest[0])
		if err != nil {
			return err
		}
		if isFile {
			_, err = os.Stdout.WriteString(v) // attachments verbatim
			return err
		}
		fmt.Println(v)
		return nil
	case "item":
		return itemCmd(u, rest)
	case "run":
		return runCmd(u, rest)
	case "inject":
		return injectCmd(u, rest)
	case "document":
		return documentCmd(u, rest)
	case "signin":
		return signinCmd(cfg, rest)
	case "signout":
		return signoutCmd(cfg, rest)
	case "databases":
		for _, n := range cfg.names() {
			mark := " "
			if strings.EqualFold(n, cfg.Default) {
				mark = "*"
			}
			fmt.Printf("%s %s\t%s\n", mark, n, cfg.path(n))
		}
		return nil
	}
	return fmt.Errorf("unknown command %q (kp --help)", cmd)
}

// parse handles flags after positional args too (`kp item get X --json`).
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func itemCmd(u *unlocker, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kp item get|list …")
	}
	fs := flag.NewFlagSet("item", flag.ContinueOnError)
	db := fs.String("db", "", "database (default from config)")
	vault := fs.String("vault", "", "alias for --db")
	field := fs.String("field", "", "print only this field")
	fields := fs.String("fields", "", "alias for --field")
	asJSON := fs.Bool("json", false, "JSON output")
	fs.Bool("reveal", false, "accepted for op compatibility")
	format := fs.String("format", "", "json (op compatibility)")
	all := fs.Bool("all", false, "list: every database, without secrets")
	noPrompt := fs.Bool("no-prompt", false, "list --all: report a locked session instead of unlocking")
	masked := fs.Bool("masked", false, "get --json: values only for username and URL")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if *db == "" {
		*db = *vault
	}
	if *field == "" {
		*field = *fields
	}
	*asJSON = *asJSON || *format == "json"
	if args[0] == "list" && *all {
		return listAllCmd(u, *asJSON, !*noPrompt)
	}
	if args[0] == "get" && len(pos) == 1 {
		if done, err := getFromAgent(u, *db, pos[0], *field, *asJSON && *masked); done {
			return err
		}
	}
	entries, err := u.open(*db)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		sort.Slice(entries, func(i, j int) bool { return entries[i].Title < entries[j].Title })
		if *asJSON {
			type row struct{ ID, Title, Group string }
			var rows []row
			for _, e := range entries {
				rows = append(rows, row{e.UUID, e.Title, e.Group})
			}
			return writeJSON(rows)
		}
		for _, e := range entries {
			fmt.Printf("%s\t%s\t%s\n", e.UUID, e.Group, e.Title)
		}
		return nil
	case "get":
		if len(pos) != 1 {
			return errors.New("usage: kp item get <entry> [--db D] [--field F] [--json]")
		}
		e, err := findEntry(entries, pos[0])
		if err != nil {
			return err
		}
		if *field != "" {
			v, err := e.field(*field)
			if err != nil {
				return err
			}
			fmt.Println(v)
			return nil
		}
		if *asJSON && *masked {
			name, _ := u.cfg.dbName(*db)
			return writeJSON(e.view(name))
		}
		if *asJSON {
			return writeJSON(e)
		}
		fmt.Printf("Title:    %s\nGroup:    %s\nID:       %s\n", e.Title, e.Group, e.UUID)
		for _, k := range e.fieldNames() {
			if k == "Title" {
				continue
			}
			v := e.Fields[k]
			if k == "Password" || strings.EqualFold(k, "otp") {
				v = "[use --field " + strings.ToLower(k) + "]"
			}
			fmt.Printf("%-9s %s\n", k+":", v)
		}
		if len(e.Files) > 0 {
			fmt.Printf("Files:    %s\n", strings.Join(e.Files, ", "))
		}
		return nil
	}
	return fmt.Errorf("unknown item command %q", args[0])
}

func listAllCmd(u *unlocker, asJSON, prompt bool) error {
	l, err := u.listAll(prompt)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(l)
	}
	if l.Locked {
		return errors.New("locked")
	}
	for db, msg := range l.Errors {
		fmt.Fprintf(os.Stderr, "kp: %s: %s\n", db, msg)
	}
	for _, e := range l.Entries {
		fmt.Printf("%s\t%s\t%s\t%s\n", e.DB, e.ID, e.Group, e.Title)
	}
	return nil
}

// getFromAgent serves `item get --field` and `--json --masked` from the
// session. done=false: not answered, decrypt in this process.
func getFromAgent(u *unlocker, db, entry, field string, masked bool) (bool, error) {
	switch {
	case field != "":
		enc, ok := u.fromAgent("FIELD", db, entry, field)
		if !ok {
			return false, nil
		}
		v, err := unb64(enc)
		if err != nil {
			return false, nil
		}
		fmt.Println(v)
		return true, nil
	case masked:
		out, ok := u.fromAgent("ENTRY", db, entry)
		var v EntryView
		if !ok || json.Unmarshal([]byte(out), &v) != nil {
			return false, nil
		}
		return true, writeJSON(v)
	}
	return false, nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runCmd(u *unlocker, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	noMask := fs.Bool("no-masking", false, "accepted for op compatibility (kp never masks)")
	_ = noMask
	if err := fs.Parse(args); err != nil {
		return err
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return errors.New("usage: kp run -- <cmd> [args]")
	}
	env := os.Environ()
	for i, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(v, "kp://") {
			continue
		}
		s, err := u.resolve(v)
		if err != nil {
			return fmt.Errorf("%s: %w", k, err)
		}
		env[i] = k + "=" + s
	}
	c := exec.Command(argv[0], argv[1:]...)
	c.Env, c.Stdin, c.Stdout, c.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		return err
	}
	return nil
}

func injectCmd(u *unlocker, args []string) error {
	fs := flag.NewFlagSet("inject", flag.ContinueOnError)
	in := fs.String("i", "", "input template (default stdin)")
	out := fs.String("o", "", "output file (default stdout, created 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var tpl []byte
	var err error
	if *in == "" {
		tpl, err = io.ReadAll(os.Stdin)
	} else {
		tpl, err = os.ReadFile(*in)
	}
	if err != nil {
		return err
	}
	res, err := inject(string(tpl), u.resolve)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.WriteString(res)
		return err
	}
	return os.WriteFile(*out, []byte(res), 0o600)
}

func signinCmd(cfg *Config, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: kp signin [<db>]")
	}
	name := ""
	if len(args) == 1 {
		name = args[0]
	}
	db, err := cfg.dbName(name)
	if err != nil {
		return err
	}
	pw, err := readPassword(fmt.Sprintf("Master password for %s: ", db))
	if err != nil {
		return err
	}
	if _, err := openDB(cfg.path(db), pw); err != nil {
		return fmt.Errorf("password not stored: %w", err)
	}
	if err := sealPassword(db, pw); err != nil {
		return fmt.Errorf("password not stored: %w", err)
	}
	removeLegacyKeychainItem(db)
	agentStop() // next call unseals again and picks up the new password
	fmt.Fprintf(os.Stderr, "sealed password for %s with the Secure Enclave (%s)\n", db, sealedPath(db))
	return nil
}

func signoutCmd(cfg *Config, args []string) error {
	agentStop()
	var dbs []string
	switch {
	case len(args) == 0:
		fmt.Fprintln(os.Stderr, "agent stopped (sealed passwords kept)")
		return nil
	case len(args) == 1 && args[0] == "--all":
		dbs = cfg.names()
	case len(args) == 1:
		db, err := cfg.dbName(args[0])
		if err != nil {
			return err
		}
		dbs = []string{db}
	default:
		return errors.New("usage: kp signout [<db>|--all]")
	}
	for _, db := range dbs {
		if err := os.Remove(sealedPath(db)); err != nil && !os.IsNotExist(err) {
			return err
		}
		removeLegacyKeychainItem(db)
	}
	fmt.Fprintln(os.Stderr, "agent stopped, sealed password removed:", strings.Join(dbs, ", "))
	return nil
}

// documentCmd mirrors `op document get`: write an entry's attachment.
func documentCmd(u *unlocker, args []string) error {
	if len(args) == 0 || args[0] != "get" {
		return errors.New("usage: kp document get <entry> [--db D] [--file NAME] [--out-file PATH] [--force]")
	}
	fs := flag.NewFlagSet("document", flag.ContinueOnError)
	db := fs.String("db", "", "database (default from config)")
	vault := fs.String("vault", "", "alias for --db")
	name := fs.String("file", "", "attachment name (needed when the entry has several)")
	outFile := fs.String("out-file", "", "write to this file (mode 0600) instead of stdout")
	output := fs.String("o", "", "alias for --out-file")
	force := fs.Bool("force", false, "overwrite an existing --out-file")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: kp document get <entry> [--db D] [--file NAME] [--out-file PATH] [--force]")
	}
	if *db == "" {
		*db = *vault
	}
	if *outFile == "" {
		*outFile = *output
	}
	entries, err := u.open(*db)
	if err != nil {
		return err
	}
	e, err := findEntry(entries, pos[0])
	if err != nil {
		return err
	}
	_, data, err := e.file(*name)
	if err != nil {
		return err
	}
	if *outFile == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(*outFile, flags, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
