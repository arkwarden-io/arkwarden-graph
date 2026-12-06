// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package query

import (
	"strings"
	"unicode/utf8"
)

// StripInvisible removes the characters that are drawn as nothing and can
// carry text a reader does not see: a name or a tag in a cloud account may
// hold them, and a result reaches an agent as plain text. It removes the
// zero-width and format characters (ZWSP, word joiner, BOM, the invisible
// math operators, the soft hyphen), the bidirectional marks, embeddings,
// overrides and isolates, the tag characters (U+E0000 to U+E007F) and the
// variation selectors other than the two that choose text or emoji.
//
// The zero-width joiner and non-joiner stay where the text needs them: a
// single one between two non-ASCII characters, as in an emoji sequence or a
// Persian or Indic word. One between ASCII characters, at an end, or in a run
// is removed, and so is the variation selector 15 or 16 unless it follows a
// character. Text with none of these is returned as it is.
func StripInvisible(s string) string {
	clean := true
	for _, r := range s {
		if invisible(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range rs {
		switch {
		case r == '\u200c' || r == '\u200d':
			if i > 0 && i+1 < len(rs) && rs[i-1] >= utf8.RuneSelf && rs[i+1] >= utf8.RuneSelf &&
				!invisible(rs[i-1]) && !invisible(rs[i+1]) && !joiner(rs[i-1]) && !joiner(rs[i+1]) {
				b.WriteRune(r)
			}
		case r == '\ufe0e' || r == '\ufe0f':
			if i > 0 && !invisible(rs[i-1]) && !joiner(rs[i-1]) && rs[i-1] != '\ufe0e' && rs[i-1] != '\ufe0f' {
				b.WriteRune(r)
			}
		case invisible(r):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func joiner(r rune) bool { return r == '\u200c' || r == '\u200d' }

// invisible reports whether r is one of the characters StripInvisible looks
// at, including the joiners and the two variation selectors it may keep.
func invisible(r rune) bool {
	switch {
	case r == '\u00ad', r == '\u034f', r == '\u061c', r == '\u180e', r == '\ufeff':
		return true
	case r >= '\u200b' && r <= '\u200f': // zero-width space, joiners, direction marks
		return true
	case r >= '\u202a' && r <= '\u202e': // embeddings and overrides
		return true
	case r >= '\u2060' && r <= '\u206f': // word joiner, invisible operators, isolates, deprecated formats
		return true
	case r >= '\ufe00' && r <= '\ufe0f': // variation selectors
		return true
	case r >= 0xe0000 && r <= 0xe007f: // tag characters
		return true
	case r >= 0xe0100 && r <= 0xe01ef: // variation selectors supplement
		return true
	}
	return false
}
