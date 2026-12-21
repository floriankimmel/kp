# kp

Read secrets from KeePass (`.kdbx`) databases, 1Password-CLI style. Built to
replace `op` after moving to Strongbox. Read-only: create and edit entries in
Strongbox.

## Install

```sh
make install          # tests, then installs kp + kp-se to ~/.local/bin (macOS, Swift + Go)
```

## Config

`~/.config/kp/config.toml` (override with `KP_CONFIG`):

```toml
default = "1Password"    # used when --db is omitted
session_ttl = "10m"      # lock after this long without a read; "0s" = Touch ID every call

[databases]
1Password = "~/Library/CloudStorage/Dropbox/Passwords.kdbx"
Work      = "~/Library/CloudStorage/GoogleDrive-…/My Drive/Work.kdbx"
```

Then seal each master password once: `kp signin 1Password` (needs Touch ID later, not now).

## Use

| 1Password | kp |
| --- | --- |
| `op read op://Private/GitHub/password` | `kp read kp://1Password/GitHub/password` |
| `op item get GitHub --fields password` | `kp item get GitHub --field password` |
| `op item get X --format json --reveal` | `kp item get X --json` (also accepts op's flags) |
| `op item list` | `kp item list [--db D]` |
| `op run -- cmd` (env `op://…`) | `kp run -- cmd` (env `kp://…`) |
| `op inject -i t -o out` (`{{ op://… }}`) | `kp inject -i t -o out` (`{{ kp://… }}`) |
| TOTP field | `kp read kp://1Password/GitHub/otp` (current code) |
| `op document get X --out-file f` | `kp document get X [--file NAME] --out-file f [--force]` |
| `op read op://…/item/file.txt` | `kp read kp://1Password/item/file.txt` (attachment by name) |

For search UIs (launcher, browser helper) there are two outputs without secrets:

```sh
kp item list --all --json [--no-prompt]   # {"locked":false,"entries":[{db,id,title,username,url,urls,group,tags,has_otp}],"errors":{db:msg}}
kp item get <id> --db D --json --masked   # field names, values only for username and URL, otp {code,period,remaining}
```

`--no-prompt` never asks for Touch ID: with no open session it prints
`{"locked":true,"entries":[]}`.

References are `kp://<database>/<entry>/<field>`. Entry = title (case-insensitive)
or id from `kp item list`; ambiguous titles error and list the ids. Fields:
`password`, `username`, `url`, `notes`, `title`, `otp` / `otp-uri`, or any
custom field name. OTP is read from `otp` (Strongbox / KeePassXC),
`TimeOtp-*` (KeePass 2.47+) or `TOTP Seed`.

## One-time codes in the browser

`browser-extension/` is a small Chromium extension (Helium, Chrome) that fills
the current one-time code into two-factor fields. It talks to kp through
native messaging and has no other permission.

```sh
kp browser install helium      # or: chrome. Registers kp as the extension's helper
```

Then open `helium://extensions`, switch on Developer mode, **Load unpacked**,
and pick the `browser-extension` folder. The extension ID is fixed
(`bgimpodifgdgfmgbalmgablebildocme`), so the helper registration matches.

- A code field is recognised by `autocomplete="one-time-code"`, by its name or
  label (otp, 2fa, verification code, …), or as six to eight one-digit boxes.
- One matching entry: the code is filled, nothing is submitted. Several: a
  small list next to the field. Session locked: a "kp is locked" hint; a click
  unlocks with Touch ID. A page load never asks for Touch ID.
- `Ctrl+Shift+U` fills the focused field whatever it is called (change it under
  `helium://extensions/shortcuts`).
- An entry belongs to a page when one of its URLs has the same registrable
  domain (`login.example.com` and `example.com`); entries for the exact host
  come first. Only https pages (and localhost) get codes.
- The extension receives the code, the entry title and the username of the
  matching entries. Never the OTP secret, a password or other entries. The
  page address comes from the browser, not from the page.

## Security model

- `kp signin <db>` checks the master password against the database, then seals
  it with a P-256 key that lives in the **Secure Enclave** (`kp-se`, CryptoKit).
  The key's access control is `privateKeyUsage + biometryCurrentSet`: the
  Enclave itself refuses to use it without a Touch ID match, and the key is
  invalidated if fingerprints are added or removed.
- Stored on disk (`~/Library/Application Support/kp/`, mode 0600): `se-key`, an
  opaque blob only this Mac's Enclave can use, and `sealed/<db>`, the master
  password encrypted with ECIES (P-256 + HKDF-SHA256 + AES-256-GCM). Copying
  these files to another machine, or reading them as another process, gets
  nothing. Nothing goes into the login Keychain.
- One Touch ID prompt unseals all databases. `kp` then starts an agent that
  holds the session **in memory only**: the master passwords and, once
  something is read, the decrypted databases. It listens on
  `~/Library/Caches/kp/agent.sock` (0600, directory 0700) and answers only
  peers with your uid.
- The session locks (the agent exits) when no entry was read for
  `session_ttl` (default 10m; `"0s"` = no agent, prompt every call), when the
  screen locks, when the Mac sleeps, or on `kp signout`. Listing entries does
  not extend it. `KP_NO_SESSION=1` bypasses the agent.
- The agent decrypts a database again when its file changes, so entries saved
  in Strongbox show up without a new unlock.
- While the agent runs, any process running as you can ask it for passwords —
  the same trade-off as `op`'s session. Use a short `session_ttl` if that matters.
- No Touch ID available (lid closed, fingerprints changed)? `kp` falls back to
  asking for the master password on the terminal; run `kp signin` again to
  re-seal with a fresh key policy.
- Decrypted entries stay in memory; `kp inject -o` writes files with mode 0600.
