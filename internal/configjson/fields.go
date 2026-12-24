// Package configjson decodes operator configuration objects with duration fields.
package configjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// DecodeFields accepts only exact, unique field names and non-null values.
// *time.Duration destinations accept Go duration strings or integer nanoseconds.
// Decode into temporary fields if the caller must leave its value intact on error.
func DecodeFields(data []byte, fields map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("JSON object required")
	}
	seen := make(map[string]struct{}, len(fields))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("JSON object key must be string")
		}
		field, ok := fields[key]
		if !ok {
			return fmt.Errorf("json: unknown field %q", key)
		}
		if _, duplicate := seen[key]; duplicate {
			return errors.New("duplicate JSON object key")
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		if bytes.Equal(raw, []byte("null")) {
			return fmt.Errorf("configuration field %q cannot be null", key)
		}
		if duration, ok := field.(*time.Duration); ok && raw[0] == '"' {
			var text string
			if err := json.Unmarshal(raw, &text); err != nil {
				return fmt.Errorf("configuration field %q: %w", key, err)
			}
			value, err := time.ParseDuration(text)
			if err != nil {
				return fmt.Errorf("configuration field %q: invalid duration", key)
			}
			*duration = value
		} else if err := json.Unmarshal(raw, field); err != nil {
			return fmt.Errorf("configuration field %q: %w", key, err)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return errors.New("invalid JSON object terminator")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	return nil
}
