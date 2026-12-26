package egressbroker

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Preserve client weights, but never advertise a wildcard or an opaque codec.
func filterAcceptEncoding(h http.Header) {
	encodings := h.Values("Accept-Encoding")
	if len(encodings) == 0 {
		return
	}
	var filtered strings.Builder
	for _, line := range encodings {
		for part := range strings.SplitSeq(line, ",") {
			part = strings.TrimSpace(part)
			token, _, _ := strings.Cut(part, ";")
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "gzip", "deflate", "zstd", "identity":
				if filtered.Len() != 0 {
					filtered.WriteString(", ")
				}
				filtered.WriteString(part)
			}
		}
	}
	if filtered.Len() == 0 {
		h.Del("Accept-Encoding")
	} else {
		h.Set("Accept-Encoding", filtered.String())
	}
}

// Multiple header lines and comma-joined encodings both describe stacks.
func upstreamEncoding(h http.Header, allowCompressed bool) (string, bool) {
	if len(h.Values("Content-Encoding")) > 1 {
		return "", false
	}
	encoding := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
		return "", true
	case "gzip", "x-gzip", "deflate", "zstd":
		return encoding, allowCompressed
	}
	return "", false
}

type boundedCountingReader struct {
	src        io.Reader
	compressed int64
}

func (r *boundedCountingReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.compressed += int64(n)
	return n, err
}

type ratioGuardReader struct {
	io.ReadCloser
	source                *boundedCountingReader
	decoded, limit, ratio int64
}

func (r *ratioGuardReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.decoded += int64(n)
	// Division avoids overflowing compressed * ratio. Never give the redactor
	// bytes from the read that exceeded either bound, even on (n, EOF).
	if r.decoded > r.limit || r.decoded > 64<<10 && (r.decoded-1)/r.ratio >= r.source.compressed {
		return 0, errors.New("upstream decompression limit exceeded")
	}
	return n, err
}

func (b *Broker) decompress(body io.Reader, encoding string) (io.ReadCloser, error) {
	source := &boundedCountingReader{src: body}
	var decoder io.ReadCloser
	var err error
	switch encoding {
	case "gzip", "x-gzip":
		decoder, err = gzip.NewReader(source)
	case "deflate":
		// HTTP deflate is zlib-wrapped, but some servers send raw DEFLATE.
		r := bufio.NewReader(source)
		header, peekErr := r.Peek(2)
		if peekErr != nil {
			return nil, peekErr
		}
		if header[0]&15 == 8 && (int(header[0])<<8|int(header[1]))%31 == 0 {
			decoder, err = zlib.NewReader(r)
		} else {
			decoder = flate.NewReader(r)
		}
	case "zstd":
		// Decode synchronously and cap the frame window as well as the output.
		d, err := zstd.NewReader(source, zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(uint64(max(1<<20, b.cfg.MaxDecompressedBodyBytes))))
		if err != nil {
			return nil, err
		}
		decoder = d.IOReadCloser()
	default:
		return nil, errors.New("unsupported upstream encoding")
	}
	if err != nil {
		return nil, err
	}
	return &ratioGuardReader{ReadCloser: decoder, source: source, limit: b.cfg.MaxDecompressedBodyBytes, ratio: int64(b.cfg.MaxDecompressionRatio)}, nil
}
