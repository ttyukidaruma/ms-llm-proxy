package router

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func FuzzParseRetryAfter(f *testing.F) {
	f.Add("0")
	f.Add("30")
	f.Add("-5")
	f.Add("10000000000")
	f.Add("18446744074")
	f.Add("99999999999999999999999")
	f.Add("+99999999999999999999999")
	f.Add("-99999999999999999999999")
	f.Add("999999999999999999999x")
	f.Add("Wed, 21 Oct 2026 07:28:00 GMT")
	f.Add("not-a-date")
	f.Add("")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, val string) {
		d := ParseRetryAfter(val, now)
		if d < 0 {
			t.Fatalf("ParseRetryAfter(%q) returned negative duration %v", val, d)
		}
		trimmed := strings.TrimSpace(val)
		if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			if secs > maxRetryAfterSeconds && d != maxRetryAfterDuration {
				t.Fatalf("ParseRetryAfter(%q) = %v, want clamp %v", val, d, maxRetryAfterDuration)
			}
		} else if errors.Is(err, strconv.ErrRange) {
			digits := strings.TrimPrefix(trimmed, "+")
			allDigits := len(digits) > 0
			for i := 0; i < len(digits); i++ {
				if digits[i] < '0' || digits[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				if d != maxRetryAfterDuration {
					t.Fatalf("ParseRetryAfter(%q) = %v, want clamp %v", val, d, maxRetryAfterDuration)
				}
			} else if d != 0 {
				t.Fatalf("ParseRetryAfter(%q) = %v, want 0 for non-digit or negative overflow", val, d)
			}
		}
	})
}
