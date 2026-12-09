package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

// HostAlias names a node-local storage endpoint inside either guest engine.
const HostAlias = "host.cellglen.internal"

// The grammar is pinned to compare-versions 6.1.1 validateAndParse, not strict
// semver: the SDK also accepts prefixes, partial versions and wildcards.
var envdVersionPattern = regexp.MustCompile(`^[vV^~<>=]*([0-9]+)(?:\.([xX*]|[0-9]+)(?:\.([xX*]|[0-9]+)(?:\.([xX*]|[0-9]+))?(?:-([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?)?)?$`)

func ValidEnvdVersion(version string) bool {
	return len(version) <= 256 && envdVersionPattern.MatchString(version)
}

type EnvdObservationOrigin struct {
	Owner        ExecutionOwner `json:"owner"`
	SandboxID    string         `json:"sandboxID"`
	OperationKey string         `json:"operationKey"`
}

type EnvdObservation struct {
	Version string                `json:"version"`
	Origin  EnvdObservationOrigin `json:"origin"`
}

func (o EnvdObservation) IsZero() bool { return o == (EnvdObservation{}) }

// Valid is structural only. It does not establish execution applicability.
func (o EnvdObservation) Valid() bool {
	return ValidEnvdVersion(o.Version) && o.Origin.Owner.NodeID != "" &&
		o.Origin.Owner.Incarnation != "" && o.Origin.Owner.Generation != 0 &&
		o.Origin.SandboxID != "" && len(o.Origin.OperationKey) > 0 && len(o.Origin.OperationKey) <= 256 &&
		!strings.ContainsAny(o.Origin.OperationKey, "\r\n\x00")
}

// An explicitly present optional fact must be complete. Absence is represented
// by omission by its enclosing codec, never null, an empty object or a partial.
func (o *EnvdObservation) UnmarshalJSON(data []byte) error {
	type fields EnvdObservation
	var decoded fields
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&decoded) != nil || d.Decode(&extra) != io.EOF || !EnvdObservation(decoded).Valid() {
		return errors.New("invalid envd observation")
	}
	*o = EnvdObservation(decoded)
	return nil
}

// LifecycleResult is optional process metadata, never a second lifecycle status.
// An empty version does not imply startup failure or permission to release custody.
type LifecycleResult struct{ EnvdVersion string }

// AcceptEnvdObservation is called by execution authority only after admission or
// authenticated transfer has proved expectedOrigin. It does not rewrite origin.
func (i *Instance) AcceptEnvdObservation(expectedOrigin EnvdObservationOrigin) bool {
	i.envdApplicable = EnvdObservation{}
	i.envdOwner = ExecutionOwner{}
	if !i.EnvdObservation.Valid() || i.EnvdObservation.Origin != expectedOrigin || expectedOrigin.SandboxID != i.ID ||
		i.Owner.NodeID == "" || i.Owner.Incarnation == "" || i.Owner.Generation == 0 {
		return false
	}
	i.envdApplicable = i.EnvdObservation
	i.envdOwner = i.Owner
	return true
}

// EnvdVersion is the single descriptor projection. A structurally valid object
// alone is not proof; mutation of the fact, subject or routing owner invalidates it.
func (i Instance) EnvdVersion() (string, bool) {
	if i.EnvdObservation.IsZero() || i.EnvdObservation != i.envdApplicable ||
		i.Owner != i.envdOwner || i.ID != i.EnvdObservation.Origin.SandboxID {
		return "", false
	}
	return i.EnvdObservation.Version, true
}
