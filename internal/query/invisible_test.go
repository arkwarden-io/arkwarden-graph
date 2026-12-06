// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package query

import "testing"

func TestStripInvisible(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", "bucket-1 ünï", "bucket-1 ünï"},
		{"zero width space", "ig\u200bnore", "ignore"},
		{"word joiner and bom", "\ufeffa\u2060b", "ab"},
		{"soft hyphen", "a\u00adb", "ab"},
		{"bidi override", "a\u202eb\u202c c\u2066d\u2069", "ab cd"},
		{"bidi marks", "a\u200eb\u200fc\u061cd", "abcd"},
		{"tag characters", "ok\U000e0049\U000e0067\U000e007f", "ok"},
		{"variation selector supplement", "a\U000e0100b\ufe01", "ab"},
		{"invisible operators", "1\u20612\u20623", "123"},
		{"joiner between ASCII", "a\u200db\u200cc", "abc"},
		{"joiner at the ends", "\u200da\u200d", "a"},
		{"emoji sequence keeps its joiners", "👩\u200d💻", "👩\u200d💻"},
		{"persian keeps its non-joiner", "می\u200cخواهم", "می\u200cخواهم"},
		{"a run of joiners goes", "é\u200d\u200dé", "éé"},
		{"emoji presentation kept", "❤\ufe0f", "❤\ufe0f"},
		{"repeated or leading selectors go", "\ufe0f❤\ufe0f\ufe0f", "❤\ufe0f"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := StripInvisible(c.in); got != c.want {
			t.Errorf("%s: StripInvisible(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// What reaches a result is stripped wherever the text is: a string, a key, a
// nested value, a stringer.
func TestNormaliseStripsInvisibleText(t *testing.T) {
	got := Normalise(map[string]any{"k\u200b": []any{"a\u202eb", map[any]any{"x\u2060": "y\u200b"}}, "s": stringerWith("p\u200bq")})
	m := got.(map[string]any)
	if v, ok := m["k"].([]any); !ok || v[0] != "ab" || v[1].(map[string]any)["x"] != "y" {
		t.Errorf("nested: %#v", got)
	}
	if m["s"] != "pq" {
		t.Errorf("stringer: %#v", m["s"])
	}
}

type stringerWith string

func (s stringerWith) String() string { return string(s) }
