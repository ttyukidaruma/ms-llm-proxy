package oidcui

import (
	"testing"
	"unicode/utf8"
)

func FuzzValidatePATLabel(f *testing.F) {
	f.Add("opencode-dev")
	f.Add("日本語ラベル")
	f.Add("bad\nlabel")
	f.Add("bad\x00label")
	f.Add("bad\x7flabel")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		label, err := validatePATLabel(raw)
		if err != nil {
			return
		}
		if utf8.RuneCountInString(label) > 64 {
			t.Fatalf("validatePATLabel accepted >64 runes: %d", utf8.RuneCountInString(label))
		}
		for _, r := range label {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("validatePATLabel accepted control char U+%04X", r)
			}
		}
	})
}

func FuzzOpenJSON(f *testing.F) {
	aead, err := deriveAESGCM("0123456789abcdef0123456789abcdef", "fuzz-test-domain")
	if err != nil {
		f.Fatal(err)
	}
	valid, err := sealJSON(aead, sessionCookiePayload{SessionID: "sid-1", UserID: "sub-1"})
	if err != nil {
		f.Fatal(err)
	}

	f.Add(valid)
	f.Add("")
	f.Add("not-base64!!!")
	f.Add("AAAA")

	f.Fuzz(func(_ *testing.T, encoded string) {
		var dst sessionCookiePayload
		_ = openJSON(aead, encoded, &dst)
	})
}
