package cli

import "strings"

func expectedSuccess(r lifecycleRequest, status int, data any) bool {
	command := r.command
	if r.recover != nil {
		command = r.recover.Command
	}
	expected := 200
	switch command {
	case "sandbox connect":
		if status != 200 && status != 201 {
			return false
		}
		expected = status
	case "sandbox create", "snapshot create", "snapshot restore":
		expected = 201
	case "sandbox timeout", "sandbox delete", "snapshot delete":
		expected = 204
	case "checkpoint publish", "checkpoint restore":
		if status != 201 && status != 202 {
			return false
		}
		m, ok := data.(map[string]any)
		if !ok {
			return false
		}
		if status == 202 {
			state, _ := m["state"].(string)
			return state == "unknown"
		}
		if command == "checkpoint publish" {
			id, _ := m["id"].(string)
			digest, _ := m["manifestSHA256"].(string)
			return identifier(id) && validSHA256Hex(digest)
		}
		id, _ := m["sandboxID"].(string)
		return identifier(id)
	}
	if r.intent {
		m, ok := data.(map[string]any)
		if !ok {
			return false
		}
		acceptance, _ := m["acceptance"].(string)
		state, _ := m["state"].(string)
		return (acceptance == "accepted" || acceptance == "unaccepted" || acceptance == "unknown") && (state == "ready" || state == "failed" || state == "pending" || state == "unknown" || state == "not_accepted" || state == "gone")
	}
	if status != expected {
		return false
	}
	if expected == 204 {
		return data == nil
	}
	if command == "sandbox list" || command == "snapshot list" {
		_, ok := data.([]any)
		return ok
	}
	m, ok := data.(map[string]any)
	if !ok {
		return false
	}
	switch command {
	case "checkpoint list":
		_, ok := m["items"].([]any)
		return ok
	case "checkpoint delete":
		id, _ := m["id"].(string)
		return checkpointCLIIdentifier(id) && r.path == "/v1/checkpoints/"+id
	}
	if command == "snapshot create" || command == "snapshot get" || command == "checkpoint get" {
		id, _ := m["id"].(string)
		return identifier(id)
	}
	if strings.HasPrefix(command, "sandbox ") || command == "snapshot restore" {
		id, _ := m["sandboxID"].(string)
		if !identifier(id) {
			return false
		}
		if command != "sandbox create" && command != "snapshot restore" {
			parts := strings.Split(r.path, "/")
			index := 2
			if strings.HasPrefix(r.path, "/v1/") || strings.HasPrefix(r.path, "/v2/") {
				index = 3
			}
			if len(parts) <= index || parts[index] != id {
				return false
			}
		}
	}
	return true
}
