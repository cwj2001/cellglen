package templatebuild

import (
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const redactedBuildArg = "[REDACTED]"

var buildArgKeySeparators = strings.NewReplacer("_", "", "-", "")

func secretBuildArgKey(key string) bool {
	key = strings.ToLower(key)
	for word := range strings.SplitSeq(key, "_") {
		switch word {
		case "key", "auth", "pwd", "pass", "pat", "pin":
			return true
		}
	}
	key = buildArgKeySeparators.Replace(key)
	for _, part := range [...]string{"secret", "token", "password", "passwd", "passphrase", "passcode", "credential", "authorization", "bearer",
		"apikey", "accesskey", "privatekey", "clientkey", "signingkey", "sshkey", "encryptionkey"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

type buildArgRedactor struct {
	patterns    []string // longest first; ties are lexically ordered
	first       [256]bool
	replacement string
}

func newBuildArgRedactor(args map[string]string) *buildArgRedactor {
	var patterns []string
	for key, value := range args {
		if value != "" && (utf8.RuneCountInString(value) >= 3 || secretBuildArgKey(key)) {
			if patterns == nil {
				patterns = make([]string, 0, len(args))
			}
			patterns = append(patterns, value)
		}
	}
	if len(patterns) == 0 {
		return nil
	}
	slices.SortFunc(patterns, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	r := &buildArgRedactor{patterns: slices.Compact(patterns), replacement: redactedBuildArg}
	for _, p := range r.patterns {
		r.first[p[0]] = true
	}
	// A short credential can occur in the usual marker itself. Use a marker
	// absent from all the arguments in this case, so receivers can scrub again.
	if slices.ContainsFunc(r.patterns, func(p string) bool { return strings.Contains(r.replacement, p) }) {
		for marker := rune('█'); ; marker++ {
			if !slices.ContainsFunc(r.patterns, func(p string) bool { return strings.ContainsRune(p, marker) }) {
				r.replacement = string(marker)
				break
			}
		}
	}
	return r
}

// At the end of a chunk, defer a partial match (even if a shorter argument
// matches now). At the end of a diagnostic, only complete matches count.
func matchBuildArg[T ~string | ~[]byte](r *buildArgRedactor, text T, final bool) (size int, pending bool) {
	if !r.first[text[0]] {
		return 0, false
	}
	for _, p := range r.patterns {
		if len(text) >= len(p) {
			if string(text[:len(p)]) == p {
				return len(p), false
			}
		} else if !final && string(text) == p[:len(text)] {
			return 0, true
		}
	}
	return 0, false
}

func (r *buildArgRedactor) replace(text string) string {
	return r.replaceText(text, math.MaxInt, true)
}

// Redact before truncation, looking beyond the retained prefix for a match.
// The limit is on the output we need, not the input we are allowed to inspect.
func (r *buildArgRedactor) replacePrefix(text string, limit int) string {
	return r.replaceText(text, limit, true)
}

func (r *buildArgRedactor) replacePossiblyClipped(text string) string {
	// Older emitters clipped the raw text at this size. A trailing partial
	// match may be the part of an argument that fit before their cutoff.
	return r.replaceText(text, math.MaxInt, len(text) != maxBuildLogBytes)
}

func (r *buildArgRedactor) replaceText(text string, limit int, final bool) string {
	if r == nil {
		return text
	}
	var out strings.Builder
	start := 0
	for i := 0; i < len(text) && i-start < limit-out.Len(); {
		n, pending := matchBuildArg(r, text[i:], final)
		if pending {
			n = len(text) - i
		}
		if n == 0 {
			i++
			continue
		}
		out.WriteString(text[start:i])
		out.WriteString(r.replacement)
		i += n
		start = i
	}
	if start == 0 {
		return text
	}
	out.WriteString(text[start : start+min(len(text)-start, max(0, limit-out.Len()))])
	return out.String()
}

func (r *buildArgRedactor) replaceMap(values map[string]string) map[string]string {
	if r == nil {
		return values
	}
	var out map[string]string
	for key, value := range values {
		if safe := r.replace(value); safe != value {
			if out == nil {
				out = maps.Clone(values)
			}
			out[key] = safe
		}
	}
	if out == nil {
		return values
	}
	return out
}

func (r *buildArgRedactor) replaceLogs(logs []string) []string {
	if r == nil {
		return logs
	}
	var out []string
	for i, line := range logs {
		if safe := r.replacePossiblyClipped(line); safe != line {
			if out == nil {
				out = slices.Clone(logs)
			}
			out[i] = safe
		}
	}
	if out == nil {
		return logs
	}
	return out
}
