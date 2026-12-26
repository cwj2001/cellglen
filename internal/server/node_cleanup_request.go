package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
)

func rejectNodeCleanupConflict(w http.ResponseWriter, code, message string) {
	writeJSON(w, http.StatusConflict, map[string]any{
		"code": http.StatusConflict, "error_code": code, "message": message,
	})
}

func parseNodeCleanupRequest(raw []byte, dst any, keys ...string) error {
	fields, err := decodeStrictJSONObject(raw)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if bytes.Equal(fields[key], []byte("null")) {
			return errors.New("null field in node cleanup request")
		}
		delete(fields, key)
	}
	if len(fields) != 0 {
		return errors.New("unknown field in node cleanup request")
	}
	return json.Unmarshal(raw, dst)
}
