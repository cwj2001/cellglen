package deploymentcheck

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var errInvalidConfig = errors.New("invalid configuration input")

// loadConfig reads only the explicitly supplied regular file. Configured paths
// are data: neither decoding nor structural validation follows them.
func loadConfig(path string, maxBytes int64, target any, managementAllowancePresent *bool) error {
	value := reflect.ValueOf(target)
	if !value.IsValid() || value.Kind() != reflect.Pointer || value.IsNil() || maxBytes <= 0 || maxBytes == 1<<63-1 {
		return errInvalidConfig
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errInvalidConfig
	}
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size > maxBytes {
		return errInvalidConfig
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes || !utf8.Valid(data) {
		return errInvalidConfig
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errInvalidConfig
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	shape := configJSONShape{fields: make(map[reflect.Type]map[string]reflect.Type)}
	if shape.checkValue(decoder, value.Type().Elem(), 0) != nil {
		return errInvalidConfig
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errInvalidConfig
	}
	// Decode into the owning type last, preserving its custom JSON/text decoding
	// and numeric range rules rather than maintaining a parallel value schema.
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errInvalidConfig
	}
	if managementAllowancePresent != nil {
		*managementAllowancePresent = shape.managementAllowancePresent
	}
	return nil
}

var (
	configJSONUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	configTextUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

type configJSONShape struct {
	fields                     map[reflect.Type]map[string]reflect.Type
	managementAllowancePresent bool
}

func nullableConfigType(t reflect.Type) bool {
	if t == nil {
		return true
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface:
		return true
	default:
		return false
	}
}

// A custom decoder owns its wire representation. Still walk every value inside
// it to enforce duplicate-key and depth limits before invoking that decoder.
func configWireType(t reflect.Type) reflect.Type {
	for t != nil {
		if t.Implements(configJSONUnmarshaler) || t.Implements(configTextUnmarshaler) ||
			(t.Kind() != reflect.Pointer && (reflect.PointerTo(t).Implements(configJSONUnmarshaler) || reflect.PointerTo(t).Implements(configTextUnmarshaler))) {
			return nil
		}
		if t.Kind() != reflect.Pointer {
			if t.Kind() == reflect.Interface {
				return nil
			}
			return t
		}
		t = t.Elem()
	}
	return nil
}

func (shape *configJSONShape) checkValue(decoder *json.Decoder, declared reflect.Type, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return errInvalidConfig
	}
	if token == nil {
		if !nullableConfigType(declared) {
			return errInvalidConfig
		}
		return nil
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return nil // The owning decoder checks scalar types and numeric ranges.
	}
	depth++
	if depth > 64 {
		return errInvalidConfig
	}
	wire := configWireType(declared)
	switch delimiter {
	case '{':
		var fields map[string]reflect.Type
		if wire != nil {
			switch wire.Kind() {
			case reflect.Struct:
				fields = shape.structFields(wire)
			case reflect.Map:
			default:
				return errInvalidConfig
			}
		}
		seen := make(map[string]bool)
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return errInvalidConfig
			}
			key, ok := token.(string)
			if !ok || seen[key] {
				return errInvalidConfig
			}
			seen[key] = true
			if depth == 1 && key == "managementBodyTimeoutSeconds" {
				shape.managementAllowancePresent = true
			}
			var child reflect.Type
			if wire != nil {
				if wire.Kind() == reflect.Struct {
					var found bool
					child, found = fields[key]
					if !found {
						return errInvalidConfig
					}
				} else {
					child = wire.Elem()
				}
			}
			if shape.checkValue(decoder, child, depth) != nil {
				return errInvalidConfig
			}
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
			return errInvalidConfig
		}
	case '[':
		var child reflect.Type
		if wire != nil {
			if wire.Kind() != reflect.Slice && wire.Kind() != reflect.Array {
				return errInvalidConfig
			}
			child = wire.Elem()
		}
		for decoder.More() {
			if shape.checkValue(decoder, child, depth) != nil {
				return errInvalidConfig
			}
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
			return errInvalidConfig
		}
	default:
		return errInvalidConfig
	}
	return nil
}

// Match encoding/json's exported-field promotion and dominance, but not its
// case-insensitive fallback. Ambiguous promoted names are not accepted fields.
func (shape *configJSONShape) structFields(t reflect.Type) map[string]reflect.Type {
	if fields, found := shape.fields[t]; found {
		return fields
	}
	type candidate struct {
		typeOf    reflect.Type
		depth     int
		tagged    bool
		ambiguous bool
	}
	candidates := make(map[string]candidate)
	ancestors := make(map[reflect.Type]bool)
	var collect func(reflect.Type, int)
	collect = func(current reflect.Type, depth int) {
		if ancestors[current] {
			return
		}
		ancestors[current] = true
		defer delete(ancestors, current)
		for i := range current.NumField() {
			field := current.Field(i)
			base := field.Type
			if base.Kind() == reflect.Pointer {
				base = base.Elem()
			}
			if !field.IsExported() && (!field.Anonymous || base.Kind() != reflect.Struct) {
				continue
			}
			tag := field.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if !validConfigJSONTag(name) {
				name = ""
			}
			if field.Anonymous && name == "" && base.Kind() == reflect.Struct {
				collect(base, depth+1)
				continue
			}
			tagged := name != ""
			if name == "" {
				name = field.Name
			}
			next := candidate{typeOf: field.Type, depth: depth, tagged: tagged}
			previous, found := candidates[name]
			switch {
			case !found || depth < previous.depth || (depth == previous.depth && tagged && !previous.tagged):
				candidates[name] = next
			case depth == previous.depth && tagged == previous.tagged:
				previous.ambiguous = true
				candidates[name] = previous
			}
		}
	}
	collect(t, 0)
	fields := make(map[string]reflect.Type)
	for name, candidate := range candidates {
		if !candidate.ambiguous {
			fields[name] = candidate.typeOf
		}
	}
	shape.fields[t] = fields
	return fields
}

func validConfigJSONTag(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if !unicode.IsLetter(char) && !unicode.IsDigit(char) && !strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", char) {
			return false
		}
	}
	return true
}
