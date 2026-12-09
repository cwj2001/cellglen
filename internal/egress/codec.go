package egress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"unicode/utf8"
)

// strict rejects duplicate keys at every depth, unknown typed fields, null
// declarations, trailing values and oversized input. Errors never echo input.
func strict(data []byte, out any) error {
	if len(data) == 0 || len(data) > MaxJSONBytes || !utf8.Valid(data) || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return fmt.Errorf("invalid egress JSON size or value")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var value func(int) error
	value = func(depth int) error {
		if depth > 16 {
			return fmt.Errorf("egress JSON nesting limit")
		}
		token, err := d.Token()
		if err != nil {
			return fmt.Errorf("invalid egress JSON")
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := make(map[string]struct{})
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return fmt.Errorf("invalid egress JSON")
				}
				s, ok := key.(string)
				if !ok {
					return fmt.Errorf("invalid egress JSON key")
				}
				if _, ok = keys[s]; ok {
					return fmt.Errorf("duplicate egress JSON field")
				}
				keys[s] = struct{}{}
				if err = value(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("invalid egress JSON delimiter")
		}
		if _, err = d.Token(); err != nil {
			return fmt.Errorf("invalid egress JSON")
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing egress JSON")
	}
	if err := exactShape(data, reflect.TypeOf(out).Elem()); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("invalid or unsupported egress field")
	}
	return nil
}

// encoding/json intentionally folds field names and truncates fixed arrays.
// Neither behavior is acceptable for policy identity.
func exactShape(data []byte, t reflect.Type) error {
	if t == reflect.TypeFor[json.RawMessage]() {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		if t.Kind() == reflect.Slice {
			return nil
		}
		return fmt.Errorf("null egress value")
	}
	if t == reflect.TypeFor[netip.Addr]() || t == reflect.TypeFor[netip.Prefix]() {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			return fmt.Errorf("invalid egress object")
		}
		allowed := make(map[string]reflect.Type, t.NumField())
		for i := range t.NumField() {
			f := t.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				allowed[name] = f.Type
			}
		}
		for name, raw := range fields {
			field, ok := allowed[name]
			if !ok {
				return fmt.Errorf("unsupported egress field")
			}
			if err := exactShape(raw, field); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		var values []json.RawMessage
		if json.Unmarshal(data, &values) != nil {
			return fmt.Errorf("invalid egress array")
		}
		if t.Kind() == reflect.Array && len(values) != t.Len() {
			return fmt.Errorf("invalid egress fixed array length")
		}
		for _, raw := range values {
			if err := exactShape(raw, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func isNull(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

func parseDestinations(raw json.RawMessage) ([]netip.Prefix, []string, error) {
	if raw == nil {
		return nil, nil, nil
	}
	if isNull(raw) {
		return nil, nil, fmt.Errorf("egress destinations must be an array")
	}
	var values []json.RawMessage
	if err := strict(raw, &values); err != nil {
		return nil, nil, err
	}
	if len(values) > MaxRules {
		return nil, nil, ErrExpansion
	}
	var prefixes []netip.Prefix
	var domains []string
	for _, v := range values {
		var s string
		if isNull(v) || json.Unmarshal(v, &s) != nil {
			return nil, nil, fmt.Errorf("invalid egress destination")
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			p, err = prefix(p)
			if err != nil {
				return nil, nil, err
			}
			prefixes = append(prefixes, p)
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Zone() != "" {
				return nil, nil, fmt.Errorf("unsupported_egress_destination: zone IDs not supported")
			}
			p, err := prefix(netip.PrefixFrom(a, a.BitLen()))
			if err != nil {
				return nil, nil, err
			}
			prefixes = append(prefixes, p)
			continue
		}
		if strings.ContainsAny(s, "/:%") {
			return nil, nil, fmt.Errorf("unsupported_egress_destination: valid IP, CIDR, or domain pattern required")
		}
		dom, err := CanonicalDomainPattern(s)
		if err != nil {
			return nil, nil, fmt.Errorf("unsupported_egress_destination: valid IP, CIDR, or domain pattern required")
		}
		domains = append(domains, dom)
	}
	return prefixes, domains, nil
}

// DecodeRequest decodes only the create egress-selector projection, not a full
// create payload. Its caller must keep the full request's bounded/strict decoder
// and must not expose Request.Infrastructure as a public create field.
func DecodeRequest(data []byte) (Request, error) {
	var wire struct {
		Internet json.RawMessage `json:"allow_internet_access"`
		Network  json.RawMessage `json:"network"`
		Native   json.RawMessage `json:"egress"`
	}
	if err := strict(data, &wire); err != nil {
		return Request{}, err
	}
	var r Request
	if wire.Internet != nil {
		if isNull(wire.Internet) {
			return Request{}, fmt.Errorf("Internet selection must be boolean")
		}
		var b bool
		if err := strict(wire.Internet, &b); err != nil {
			return Request{}, err
		}
		r.Internet = &b
	}
	if wire.Network != nil {
		var network struct {
			Allow  json.RawMessage `json:"allowOut"`
			Deny   json.RawMessage `json:"denyOut"`
			Public json.RawMessage `json:"allowPublicTraffic"`
		}
		if err := strict(wire.Network, &network); err != nil {
			return Request{}, err
		}
		// False asserts the existing authenticated-only data plane. It is not
		// an egress selector and must not enter the captured policy identity.
		if network.Public != nil && !bytes.Equal(bytes.TrimSpace(network.Public), []byte("false")) {
			return Request{}, fmt.Errorf("allowPublicTraffic supports only false")
		}
		var err error
		if r.AllowOut, r.AllowDomains, err = parseDestinations(network.Allow); err != nil {
			return Request{}, err
		}
		if r.DenyOut, r.DenyDomains, err = parseDestinations(network.Deny); err != nil {
			return Request{}, err
		}
		r.NetworkPresent = true
	}
	if wire.Native != nil {
		var s Selection
		if err := strict(wire.Native, &s); err != nil {
			return Request{}, err
		}
		r.Native = &s
	}
	return normalizeRequest(r, true)
}

func DecodeCeiling(data []byte) (Ceiling, error) {
	var c Ceiling
	if err := strict(data, &c); err != nil {
		return Ceiling{}, err
	}
	return normalizeCeiling(c, true)
}

func DecodeCaptured(data []byte) (Captured, error) {
	var c Captured
	if err := strict(data, &c); err != nil {
		return Captured{}, err
	}
	if err := ValidateCaptured(c); err != nil {
		return Captured{}, err
	}
	return c, nil
}

// DecodeDeclaration validates the internal typed request wire value. Public
// create handlers must use DecodeRequest instead; this form also carries trusted
// infrastructure selections and is for authenticated node/helper transport only.
func DecodeDeclaration(data []byte) (Request, error) {
	var r Request
	if err := strict(data, &r); err != nil {
		return Request{}, err
	}
	return normalizeRequest(r, false)
}
