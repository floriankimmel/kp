package main

import (
	"sort"
	"strings"
)

// Summary is what search UIs get: enough to find an entry, no secrets.
type Summary struct {
	DB       string   `json:"db"`
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Username string   `json:"username,omitempty"`
	URL      string   `json:"url,omitempty"`
	URLs     []string `json:"urls,omitempty"` // additional URLs (KP2A_URL*, URL-*)
	Group    string   `json:"group,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	HasOTP   bool     `json:"has_otp"`
}

// Listing is the output of `kp item list --all --json`.
type Listing struct {
	Locked  bool              `json:"locked"`
	Entries []Summary         `json:"entries"`
	Errors  map[string]string `json:"errors,omitempty"` // per database
}

// fail records that database n could not be read.
func (l *Listing) fail(n string, err error) {
	if l.Errors == nil {
		l.Errors = map[string]string{}
	}
	l.Errors[n] = err.Error()
}

// EntryView is one entry with only username and URL as values; every other
// field is listed by name and read on request.
type EntryView struct {
	DB     string      `json:"db"`
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Group  string      `json:"group,omitempty"`
	Tags   []string    `json:"tags,omitempty"`
	Fields []FieldView `json:"fields"`
	OTP    *OTPView    `json:"otp,omitempty"`
	Files  []string    `json:"files,omitempty"`
}

type FieldView struct {
	Name      string `json:"name"`
	Value     string `json:"value,omitempty"` // only username and URL
	Protected bool   `json:"protected"`
}

type OTPView struct {
	Code      string `json:"code"`
	Period    int64  `json:"period"`
	Remaining int64  `json:"remaining"` // seconds the code stays valid
}

func (e *Entry) summary(db string) Summary {
	s := Summary{
		DB: db, ID: e.UUID, Title: e.Title, Group: e.Group, Tags: e.Tags,
		Username: e.Fields["UserName"], URL: e.Fields["URL"], HasOTP: e.otpURI() != "",
	}
	for _, k := range e.fieldNames() {
		if isExtraURLField(k) && e.Fields[k] != "" {
			s.URLs = append(s.URLs, e.Fields[k])
		}
	}
	return s
}

// isExtraURLField: additional URLs as KeePass2Android writes them
// (KP2A_URL_1) and as the 1Password import writes them (URL-website-2).
func isExtraURLField(k string) bool {
	return strings.HasPrefix(k, "KP2A_URL") || strings.HasPrefix(k, "URL-")
}

func summaries(db string, entries []Entry) []Summary {
	out := make([]Summary, 0, len(entries))
	for i := range entries {
		out = append(out, entries[i].summary(db))
	}
	return out
}

// isSecretField: everything but the username and the URL. Databases often
// keep recovery codes or PINs in notes and unprotected custom fields, so the
// protected flag alone is not enough to decide what may be shown.
func (e *Entry) isSecretField(k string) bool {
	return k != "UserName" && k != "URL"
}

func (e *Entry) otpView() (*OTPView, error) {
	code, period, remaining, err := totpAt(e.otpURI())
	if err != nil {
		return nil, err
	}
	return &OTPView{Code: code, Period: period, Remaining: remaining}, nil
}

var fieldOrder = map[string]int{"UserName": 1, "Password": 2, "URL": 3, "Notes": 4}

func (e *Entry) view(db string) EntryView {
	v := EntryView{DB: db, ID: e.UUID, Title: e.Title, Group: e.Group, Tags: e.Tags, Files: e.Files}
	names := e.fieldNames()
	rank := func(k string) int {
		if r, ok := fieldOrder[k]; ok {
			return r
		}
		return len(fieldOrder) + 1
	}
	sort.SliceStable(names, func(i, j int) bool { return rank(names[i]) < rank(names[j]) })
	for _, k := range names {
		if k == "Title" || e.Fields[k] == "" {
			continue
		}
		f := FieldView{Name: k, Protected: e.isSecretField(k)}
		if !f.Protected {
			f.Value = e.Fields[k]
		}
		v.Fields = append(v.Fields, f)
	}
	if e.otpURI() != "" {
		v.OTP, _ = e.otpView()
	}
	return v
}
