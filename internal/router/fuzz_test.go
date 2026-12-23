package router

import (
	"testing"
	"time"
)

func FuzzParseRetryAfter(f *testing.F) {
	f.Add("0")
	f.Add("30")
	f.Add("-5")
	f.Add("10000000000")
	f.Add("99999999999999999999999")
	f.Add("Wed, 21 Oct 2026 07:28:00 GMT")
	f.Add("not-a-date")
	f.Add("")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, val string) {
		d := ParseRetryAfter(val, now)
		if d < 0 {
			t.Fatalf("ParseRetryAfter(%q) returned negative duration %v", val, d)
		}
	})
}
