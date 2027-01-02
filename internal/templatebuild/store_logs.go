package templatebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"
)

const (
	buildLogsSchema         = "cellglen.template.build-logs/1"
	buildLogsFinalObject    = "logs.json"
	buildLogsLiveObject     = "logs-live.json"
	buildLogsFinalSuffix    = ".logs.json"
	buildLogsLiveSuffix     = ".logs.live.json"
	maxStoredBuildLogsBytes = 16 << 20
)

type storedBuildLogs struct {
	Schema            string      `json:"schema"`
	TemplateID        string      `json:"templateID"`
	BuildID           string      `json:"buildID"`
	LogOffset         int         `json:"logOffset"`
	Logs              []string    `json:"logs"`
	LogTimes          []time.Time `json:"logTimes"`
	BuildArgsRedacted bool        `json:"buildArgsRedacted,omitempty"`
}

type artifactLogStore interface {
	putLiveBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error
	putFinalBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error
	getLiveBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error)
	getFinalBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error)
	deleteBuildLogs(ctx context.Context, templateID, buildID string) error
}

func validBuildLogRange(snap storedBuildLogs) bool {
	return len(snap.Logs) <= maxBuildLogLines && len(snap.Logs) == len(snap.LogTimes) &&
		snap.LogOffset >= 0 && snap.LogOffset <= math.MaxInt-len(snap.Logs)
}

func encodeStoredBuildLogs(snap storedBuildLogs) ([]byte, error) {
	if !validBuildLogRange(snap) {
		return nil, errors.New("invalid template build log range")
	}
	// Leave space for the envelope (including both IDs, field names, the
	// offset, and the encoder's newline). Budget only the newest suffix.
	const maxEntriesBytes = maxStoredBuildLogsBytes - 512
	var stamp [len(time.RFC3339Nano)]byte
	cut, size := len(snap.Logs), 0
	for cut > 0 {
		i := cut - 1
		// Timestamp quotes and one comma per array, conservatively including
		// the first entry in each array.
		size += buildLogJSONStringSize(snap.Logs[i]) + len(snap.LogTimes[i].AppendFormat(stamp[:0], time.RFC3339Nano)) + 4
		if size > maxEntriesBytes {
			break
		}
		cut = i
	}
	snap.LogOffset += cut
	snap.Logs, snap.LogTimes = snap.Logs[cut:], snap.LogTimes[cut:]
	if snap.Logs == nil {
		snap.Logs = []string{}
	}
	if snap.LogTimes == nil {
		snap.LogTimes = []time.Time{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(snap); err != nil {
		return nil, err
	}
	if err := checkStoredBuildLogsSize(int64(buf.Len())); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildLogJSONStringSize assumes the UTF-8 normalization performed by logBuild.
// It includes both quotes and mirrors encoding/json with HTML escaping off.
func buildLogJSONStringSize(line string) int {
	size := len(line) + 2
	for _, r := range line {
		switch r {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			size++
		case '\u2028', '\u2029':
			size += 3
		default:
			if r < ' ' {
				size += 5
			}
		}
	}
	return size
}

func decodeStoredBuildLogs(ctx context.Context, r io.Reader, templateID, buildID string) (storedBuildLogs, error) {
	var snap storedBuildLogs
	limited := &io.LimitedReader{R: bundleContextReader{ctx, r}, N: maxStoredBuildLogsBytes + 1}
	dec := json.NewDecoder(limited)
	dec.UseNumber()
	if err := expectBuildLogDelim(dec, '{'); err != nil {
		return storedBuildLogs{}, err
	}
	seen := make(map[string]struct{}, 7)
	for dec.More() {
		key, err := readBuildLogString(dec)
		if err != nil {
			return storedBuildLogs{}, err
		}
		if _, ok := seen[key]; ok {
			return storedBuildLogs{}, fmt.Errorf("duplicate template build log field %q", key)
		}
		seen[key] = struct{}{}
		switch key {
		case "schema":
			snap.Schema, err = readBuildLogString(dec)
		case "templateID":
			snap.TemplateID, err = readBuildLogString(dec)
		case "buildID":
			snap.BuildID, err = readBuildLogString(dec)
		case "buildArgsRedacted":
			var token json.Token
			token, err = dec.Token()
			if err == nil {
				var ok bool
				if snap.BuildArgsRedacted, ok = token.(bool); !ok {
					err = errors.New("expected boolean")
				}
			}
		case "logOffset":
			var token json.Token
			token, err = dec.Token()
			if err == nil {
				if n, ok := token.(json.Number); ok {
					snap.LogOffset, err = strconv.Atoi(string(n))
				} else {
					err = errors.New("expected integer")
				}
			}
		case "logs":
			snap.Logs, err = readBuildLogArray(dec, func(s string) (string, error) {
				if len(s) > maxBuildLogBytes {
					return "", errors.New("template build log line exceeds size limit")
				}
				return s, nil
			})
		case "logTimes":
			snap.LogTimes, err = readBuildLogArray(dec, func(s string) (time.Time, error) {
				return time.Parse(time.RFC3339Nano, s)
			})
		default:
			return storedBuildLogs{}, errors.New("unknown template build log field")
		}
		if err != nil {
			// Parse errors can include the entire offending value. Never copy
			// untrusted log contents into the controller's warning stream.
			if ctx.Err() != nil {
				return storedBuildLogs{}, ctx.Err()
			}
			return storedBuildLogs{}, fmt.Errorf("invalid template build log field %q", key)
		}
	}
	if err := expectBuildLogDelim(dec, '}'); err != nil {
		return storedBuildLogs{}, err
	}
	_, err := dec.Token()
	if ctx.Err() != nil {
		return storedBuildLogs{}, ctx.Err()
	}
	if err != io.EOF || limited.N == 0 {
		return storedBuildLogs{}, errors.New("trailing data or size limit exceeded in template build logs")
	}
	// Only the redaction marker is optional on legacy snapshots.
	delete(seen, "buildArgsRedacted")
	if len(seen) != 6 || snap.Schema != buildLogsSchema || snap.TemplateID != templateID || snap.BuildID != buildID || !validBuildLogRange(snap) {
		return storedBuildLogs{}, errors.New("invalid stored template build logs")
	}
	return snap, nil
}

func expectBuildLogDelim(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != want {
		return fmt.Errorf("expected %q in template build logs", want)
	}
	return nil
}

func readBuildLogString(dec *json.Decoder) (string, error) {
	token, err := dec.Token()
	if err != nil {
		return "", err
	}
	if s, ok := token.(string); ok {
		return s, nil
	}
	return "", errors.New("expected string")
}

func readBuildLogArray[T any](dec *json.Decoder, parse func(string) (T, error)) ([]T, error) {
	if err := expectBuildLogDelim(dec, '['); err != nil {
		return nil, err
	}
	values := []T{}
	for dec.More() {
		if len(values) == maxBuildLogLines {
			return nil, errors.New("template build log array exceeds cardinality limit")
		}
		s, err := readBuildLogString(dec)
		if err != nil {
			return nil, err
		}
		value, err := parse(s)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, expectBuildLogDelim(dec, ']')
}

func checkStoredBuildLogsSize(size int64) error {
	if size < 1 || size > maxStoredBuildLogsBytes {
		return errors.New("invalid stored template build log size")
	}
	return nil
}

func readBuildLogsData(ctx context.Context, r io.Reader, size int64) ([]byte, error) {
	if err := checkStoredBuildLogsSize(size); err != nil {
		return nil, err
	}
	limited := io.LimitReader(bundleContextReader{ctx, r}, maxStoredBuildLogsBytes+1)
	data := make([]byte, int(size))
	if _, err := io.ReadFull(limited, data); err != nil {
		return nil, err
	}
	var extra [1]byte
	switch _, err := io.ReadFull(limited, extra[:]); err {
	case io.EOF:
		return data, nil
	case nil:
		return nil, errors.New("stored template build log size changed during read")
	default:
		return nil, err
	}
}
