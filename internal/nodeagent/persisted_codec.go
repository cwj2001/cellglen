package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"io"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/qos"
)

// nestedCodecFields names root fields whose typed UnmarshalJSON performs its
// own full strict validation. All other subtrees retain recursive checks here.
func strictPersisted(data []byte, value any, nestedCodecFields ...string) error {
	if !uniquePersistedFields(data, nestedCodecFields...) {
		return errors.New("duplicate or invalid persisted fields")
	}
	return decodePersisted(data, value)
}

func decodePersisted(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(value) != nil || d.Decode(&extra) != io.EOF {
		return errors.New("invalid persisted encoding")
	}
	return nil
}

// Shadow optional pointers while decoding: a value codec sees explicit null as
// well as an object, whereas encoding/json silently sets a pointer to nil.
type qosOverrideField struct {
	value *qos.WorkloadQoS
}

func (f *qosOverrideField) UnmarshalJSON(data []byte) error {
	var value qos.WorkloadQoS
	if err := value.UnmarshalJSON(data); err != nil {
		return err
	}
	f.value = &value
	return nil
}

func uniqueQoSFields(data []byte) bool {
	return checkPersistedFields(data, []string{"qos"}, func(key string, root bool) (string, bool) {
		return key, !root || key == "qos" || !strings.EqualFold(key, "qos")
	})
}

func (r *CreateRequest) UnmarshalJSON(data []byte) error {
	type fields CreateRequest
	var value struct {
		fields
		QoS qosOverrideField `json:"qos"`
	}
	if !uniqueQoSFields(data) || decodePersisted(data, &value) != nil {
		return errors.New("invalid private create request")
	}
	*r = CreateRequest(value.fields)
	r.QoS = value.QoS.value
	return nil
}

// Only the current explicitly versioned private codec is accepted.
func persistedFormat(data []byte) (int, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return 0, errors.New("invalid persisted object")
	}
	if raw, ok := fields["format"]; ok {
		var version int
		if json.Unmarshal(raw, &version) != nil || version != 3 {
			return 0, errors.New("unsupported persisted format")
		}
		return version, nil
	}
	return 0, errors.New("persisted format required")
}

func (i instanceDTO) MarshalJSON() ([]byte, error) {
	type fields instanceDTO
	return json.Marshal(struct {
		Format int `json:"format"`
		fields
	}{3, fields(i)})
}
func (i *instanceDTO) UnmarshalJSON(data []byte) error {
	if _, err := persistedFormat(data); err != nil {
		return err
	}
	type fields instanceDTO
	var current struct {
		Format int `json:"format"`
		fields
		QoS qosOverrideField `json:"qos"`
	}
	if !uniqueQoSFields(data) || decodePersisted(data, &current) != nil {
		return errors.New("invalid private instance")
	}
	value := instanceDTO(current.fields)
	value.QoS = current.QoS.value
	if (value.AccessToken != "" || value.Egress.Version != 0) && egress.ValidateCaptured(value.Egress) != nil {
		return errors.New("invalid private instance egress")
	}
	if !value.EnvdObservation.IsZero() && (!value.EnvdObservation.Valid() || value.EnvdObservation.Origin.SandboxID != value.ID) {
		return errors.New("invalid private instance observation")
	}
	if value.StorageMode != "" && core.ValidateStorageMode(value.StorageMode, value.StorageBindingID) != nil {
		return errors.New("invalid private instance storage")
	}
	*i = value
	return nil
}
func (q command) MarshalJSON() ([]byte, error) {
	if isLiveVolumeOperation(q.Operation) {
		return marshalLiveVolumeCommand(q)
	}
	if q.Operation == "lifetimeSet" || q.Timeout != nil {
		if !validCommand(q) {
			return nil, errors.New("invalid lifetime command")
		}
		return json.Marshal(lifetimeCommandWire{3, q.Key, q.Operation, q.ID, q.Timeout})
	}
	type fields command
	return json.Marshal(struct {
		Format int `json:"format"`
		fields
	}{3, fields(q)})
}
func (q *command) UnmarshalJSON(data []byte) error {
	var header struct {
		Format    int    `json:"format"`
		Operation string `json:"operation"`
	}
	if json.Unmarshal(data, &header) != nil {
		return errors.New("invalid persisted command")
	}
	if isLiveVolumeOperation(header.Operation) {
		return unmarshalLiveVolumeCommand(data, q, header.Operation)
	}
	if header.Format == 3 && header.Operation == "lifetimeSet" {
		var value lifetimeCommandWire
		if strictPersisted(data, &value) != nil {
			return errors.New("invalid lifetime command codec")
		}
		*q = command{Key: value.Key, Operation: value.Operation, ID: value.ID, Timeout: value.Timeout}
		if !validCommand(*q) || q.Operation != "lifetimeSet" {
			return errors.New("invalid lifetime command")
		}
		return nil
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil {
		return errors.New("invalid persisted command")
	}
	if _, exists := members["timeout"]; exists {
		return errors.New("lifetime fields require format 3")
	}
	if _, err := persistedFormat(data); err != nil {
		return err
	}
	type fields command
	var value struct {
		Format int `json:"format"`
		fields
	}
	if header.Operation == "applyStreamPolicy" {
		if !uniquePersistedFields(data) || json.Unmarshal(data, &value) != nil || !validCommand(command(value.fields)) {
			return errors.New("invalid stream command")
		}
	} else if err := strictPersisted(data, &value, "create"); err != nil {
		return err
	}
	*q = command(value.fields)
	if q.AcceptedEgress != nil && egress.ValidateCaptured(*q.AcceptedEgress) != nil {
		return errors.New("invalid accepted egress policy")
	}
	if q.Operation == "lifetimeSet" {
		return errors.New("lifetime command requires format 3")
	}
	return nil
}
func (r response) MarshalJSON() ([]byte, error) {
	type fields response
	return json.Marshal(struct {
		Format int `json:"format"`
		fields
	}{3, fields(r)})
}
func (r *response) UnmarshalJSON(data []byte) error {
	if _, err := persistedFormat(data); err != nil {
		return err
	}
	type fields response
	var value struct {
		Format int `json:"format"`
		fields
	}
	if err := strictPersisted(data, &value, "instance", "instances"); err != nil {
		return err
	}
	*r = response(value.fields)
	return nil
}

// Authenticate exact canonical accepted bytes before comparing the request.
func acceptedCommand(data []byte, expected string, requested command) (command, bool) {
	var original command
	if json.Unmarshal(data, &original) != nil || digestPayload(data) != expected || digest(original) != expected {
		return command{}, false
	}
	comparable := original
	comparable.AcceptedEgress = nil
	requested.AcceptedEgress = nil
	// Response preference is not a change of execution identity.
	if comparable.Create != nil && requested.Create != nil && comparable.Create.Async != requested.Create.Async {
		c := *comparable.Create
		c.Async = requested.Create.Async
		comparable.Create = &c
	}
	return original, digest(comparable) == digest(requested)
}

// JSON's last-key-wins decoding must not choose between conflicting private
// format, port or observation declarations.
func uniquePersistedFields(data []byte, nestedCodecFields ...string) bool {
	return checkPersistedFields(data, nestedCodecFields, nil)
}

// A typed object may need to reject aliases that encoding/json would match
// case-insensitively. Map keys in other private records remain case-sensitive.
func checkPersistedFields(data []byte, nestedCodecFields []string, fieldName func(key string, root bool) (string, bool)) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	var value func(root bool) bool
	value = func(root bool) bool {
		// Peek only to choose the standard decoder API. Decode still consumes
		// and validates separators, string syntax and escapes in its own state.
		// Keys always use Token below; uniqueness needs their unescaped values,
		// but materializing a potentially large string value proves nothing.
		offset := int(d.InputOffset())
		for offset < len(data) && (data[offset] == ' ' || data[offset] == '\t' || data[offset] == '\r' || data[offset] == '\n' || data[offset] == ':' || data[offset] == ',') {
			offset++
		}
		if offset < len(data) && data[offset] == '"' {
			var raw json.RawMessage
			return d.Decode(&raw) == nil
		}
		token, err := d.Token()
		if err != nil {
			return false
		}
		delim, nested := token.(json.Delim)
		if !nested {
			return true
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for d.More() {
				token, err := d.Token()
				key, ok := token.(string)
				if err != nil || !ok {
					return false
				}
				if fieldName != nil {
					key, ok = fieldName(key, root)
					if !ok {
						return false
					}
				}
				if _, duplicate := seen[key]; duplicate {
					return false
				}
				seen[key] = struct{}{}
				if root && slices.Contains(nestedCodecFields, key) {
					var raw json.RawMessage
					if d.Decode(&raw) != nil {
						return false
					}
				} else if !value(false) {
					return false
				}
			}
			close, err := d.Token()
			return err == nil && close == json.Delim('}')
		case '[':
			for d.More() {
				if !value(false) {
					return false
				}
			}
			close, err := d.Token()
			return err == nil && close == json.Delim(']')
		}
		return false
	}
	if !value(true) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
