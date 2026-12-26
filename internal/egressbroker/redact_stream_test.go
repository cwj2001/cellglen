package egressbroker

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestRedactHeadersDeletesMatchingNamesAndIgnoresEmptyPatterns(t *testing.T) {
	h := http.Header{
		"x-MiXeD-ToKeN-value": {"ordinary value"},
		"X-Literal":           {"mixed-token", "MiXeD-ToKeN"},
		"X-Untouched":         {"keep"},
	}
	redactHeaders(h, []string{"", "mixed-token", ""})
	if _, exists := h["x-MiXeD-ToKeN-value"]; exists || len(h) != 2 {
		t.Fatalf("secret-bearing header was not deleted: %v", h)
	}
	if !slices.Equal(h.Values("X-Literal"), []string{"[REDACTED]", "MiXeD-ToKeN"}) ||
		h.Get("X-Untouched") != "keep" {
		t.Fatalf("header values did not use exact, nonempty redaction: %v", h)
	}
}

// Find each next occurrence in the complete string, independent of chunking.
func referenceStreamRedaction(input string, secrets []string, replacement string) string {
	var out strings.Builder
	for input != "" {
		first, width := len(input), 0
		for _, s := range secrets {
			if s == "" {
				continue
			}
			i := strings.Index(input, s)
			if i >= 0 && (i < first || i == first && len(s) > width) {
				first, width = i, len(s)
			}
		}
		out.WriteString(input[:first])
		if width == 0 {
			break
		}
		out.WriteString(replacement)
		input = input[first+width:]
	}
	return out.String()
}

func TestRedactingReader(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input       string
		secrets     []string
		replacement string
	}{
		{"empty input", "", []string{"abc"}, "x"},
		{"no matches", "unchanged", []string{"key"}, "x"},
		{"start middle end", "abc-abc-abc", []string{"abc"}, "*"},
		{"adjacent", "keykeykey", []string{"key"}, "[key removed]"},
		{"longest", "abcdef abc! abcde", []string{"abc", "abcdef"}, "*"},
		{"leftmost", "abcd bcd abcdef", []string{"bcd", "bcdef", "abc"}, "*"},
		{"multiple", "foo:bar/bazfoo", []string{"", "bar", "foo", "bar", "baz"}, "hidden"},
		{"unfinished prefix", "abcdef-abcde", []string{"abcdef"}, "*"},
		{"empty replacement", "abXYZcdXYZ", []string{"XYZ", "abcd"}, ""},
		{"all removed", "aaaaaaaa", []string{"a", "aaa"}, ""},
		{"binary", "\xffa\x00\xff\xfe\x00", []string{"\x00\xff", "\xfe"}, "\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := referenceStreamRedaction(tc.input, tc.secrets, tc.replacement)
			for _, wrap := range []struct {
				name string
				fn   func(io.Reader) io.Reader
			}{
				{"one byte", iotest.OneByteReader},
				{"half", iotest.HalfReader},
				{"data and EOF", iotest.DataErrReader},
			} {
				for _, size := range []int{1, 32} {
					src := wrap.fn(strings.NewReader(tc.input))
					r := RedactingReader(src, tc.secrets, tc.replacement)
					var got strings.Builder
					_, err := io.CopyBuffer(&got, r, make([]byte, size))
					if err != nil || got.String() != want {
						t.Fatalf("%s, dst=%d: got %q, %v; want %q", wrap.name, size, got.String(), err, want)
					}
				}
			}
		})
	}
}

func TestRedactingReaderPassThrough(t *testing.T) {
	src := strings.NewReader("unchanged")
	for _, secrets := range [][]string{nil, {}, {"", ""}} {
		if RedactingReader(src, secrets, "*") != src {
			t.Fatalf("secrets %q: did not return original reader", secrets)
		}
	}
}

type redactionChunks []string

func (c *redactionChunks) Read(p []byte) (int, error) {
	if len(*c) == 0 {
		return 0, io.EOF
	}
	chunk := (*c)[0]
	n := copy(p, chunk)
	if n == len(chunk) {
		*c = (*c)[1:]
	} else {
		(*c)[0] = chunk[n:]
	}
	return n, nil
}

func TestRedactingReaderEverySplit(t *testing.T) {
	const input = "before:abcdefabc:after"
	secrets := []string{"abc", "abcdef", "bcde"}
	want := referenceStreamRedaction(input, secrets, "[hidden]")
	for i := 1; i < len(input); i++ {
		src := redactionChunks{input[:i], input[i:]}
		got, err := io.ReadAll(RedactingReader(&src, secrets, "[hidden]"))
		if err != nil || string(got) != want {
			t.Fatalf("split at %d: got %q, %v; want %q", i, got, err, want)
		}
	}
}

func TestRedactingReaderSafeOutputBeforeRefill(t *testing.T) {
	src := redactionChunks{"ok:abc", "def!"}
	r := RedactingReader(&src, []string{"abc", "abcdef"}, "*")
	buf := make([]byte, 32)
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "ok:" || len(src) != 1 {
		t.Fatalf("first read: got %q, %v, %d chunks left; want just the safe prefix", buf[:n], err, len(src))
	}
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "*!" {
		t.Fatalf("remaining output: got %q, %v; want *!", got, err)
	}
}

func TestRedactingReaderTerminalError(t *testing.T) {
	failure := errors.New("upstream failure")
	for _, terminal := range []error{io.EOF, failure} {
		for _, withData := range []bool{false, true} {
			src := io.MultiReader(strings.NewReader("ok:abcdef-abc"), iotest.ErrReader(terminal))
			if withData {
				src = iotest.DataErrReader(src)
			}
			r := RedactingReader(src, []string{"abc", "abcdef"}, "[hidden]").(*redactingReader)
			storage := r.buf
			var got strings.Builder
			_, err := io.CopyBuffer(&got, r, make([]byte, 1))
			wantErr := terminal
			if terminal == io.EOF {
				wantErr = nil // io.CopyBuffer consumes EOF.
			}
			if err != wantErr || got.String() != "ok:[hidden]-[hidden]" {
				t.Fatalf("terminal=%v withData=%t: got %q, %v", terminal, withData, got.String(), err)
			}
			for _, b := range storage {
				if b != 0 {
					t.Fatalf("buffer not wiped after %v", terminal)
				}
			}
		}
	}
}

func TestRedactingReaderBoundedBuffer(t *testing.T) {
	const secret = "token"
	const blocks, perBlock = 96, 8192
	block := strings.Repeat(secret, perBlock)
	src := redactionChunks(slices.Repeat([]string{block}, blocks))
	r := RedactingReader(&src, []string{secret}, "*").(*redactingReader)
	buf := make([]byte, 4096)
	total := 0
	for {
		n, err := r.Read(buf)
		if cap(r.buf) > redactReadSize+len(secret)-1 {
			t.Fatalf("read buffer grew to %d bytes", cap(r.buf))
		}
		if bytes.Count(buf[:n], []byte("*")) != n {
			t.Fatal("unexpected bytes in redacted stream")
		}
		total += n
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if total != blocks*perBlock {
		t.Fatalf("got %d replacements, want %d", total, blocks*perBlock)
	}
}

func TestRedactingReaderRandomChunks(t *testing.T) {
	rng := rand.New(rand.NewPCG(123, 456))
	random := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abc\xff"[rng.IntN(4)]
		}
		return string(b)
	}
	for trial := range 300 {
		input := random(rng.IntN(200))
		secrets := make([]string, 1+rng.IntN(8))
		for i := range secrets {
			secrets[i] = random(rng.IntN(8))
		}
		replacement := random(rng.IntN(12))
		want := referenceStreamRedaction(input, secrets, replacement)
		var src redactionChunks
		for rest := input; rest != ""; {
			n := min(len(rest), 1+rng.IntN(16))
			src = append(src, rest[:n])
			rest = rest[n:]
		}
		var got strings.Builder
		r := RedactingReader(&src, secrets, replacement)
		_, err := io.CopyBuffer(&got, r, make([]byte, 1+rng.IntN(16)))
		if err != nil || got.String() != want {
			t.Fatalf("trial %d: input=%q secrets=%q replacement=%q: got %q, %v; want %q",
				trial, input, secrets, replacement, got.String(), err, want)
		}
	}
}
