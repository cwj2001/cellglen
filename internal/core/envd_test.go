package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEnvdVersionUsesPinnedSDKGrammarWithoutNormalization(t *testing.T) {
	for _, value := range []string{"0.10.0-rotation.transaction41.local", "v01.002.0003+Build.7", "^1", "~1.2", ">=1.2.3", "1.x", "1.2.*", "1.2.3.4-alpha.5+build.6", "1.2.3-" + strings.Repeat("a", 250)} {
		if !ValidEnvdVersion(value) {
			t.Errorf("SDK version rejected: %q", value)
		}
	}
	for _, value := range []string{"", "unknown", "null", " 1.2.3", "1.2.3 ", "1.2.3/guest", "1.2-alpha", "1.2+build", "1.2.3-", "1.2.3+", "1.2.3.4.5", "1.2.3-ſ", "1.2.3+K", "1.2.3-" + strings.Repeat("a", 251)} {
		if ValidEnvdVersion(value) {
			t.Errorf("non-SDK or oversized version accepted: %q", value)
		}
	}
}

func TestObservationRequiresAuthorityAdmissionAndInvalidatesOnMutation(t *testing.T) {
	owner := ExecutionOwner{NodeID: "node", Incarnation: "incarnation", Generation: 3}
	origin := EnvdObservationOrigin{Owner: owner, SandboxID: "sandbox", OperationKey: "actual-accepted-operation"}
	fact := EnvdObservation{Version: "v01.2.3+local", Origin: origin}
	i := Instance{ID: origin.SandboxID, Owner: owner, EnvdObservation: fact}
	if !fact.Valid() {
		t.Fatal("complete observation is structurally invalid")
	}
	if _, known := i.EnvdVersion(); known {
		t.Fatal("a literal observation bypassed authority admission")
	}
	wrong := origin
	wrong.OperationKey = "another-operation"
	if i.AcceptEnvdObservation(wrong) {
		t.Fatal("mismatched accepted operation authorized observation")
	}
	if !i.AcceptEnvdObservation(origin) {
		t.Fatal("proved observation was refused")
	}
	if version, known := i.EnvdVersion(); !known || version != fact.Version {
		t.Fatal("projection normalized or lost the raw observation")
	}
	for _, mutate := range []func(*Instance){
		func(i *Instance) { i.ID = "different-sandbox" },
		func(i *Instance) { i.Owner.Generation++ },
		func(i *Instance) { i.Owner.Incarnation = "replacement" },
		func(i *Instance) { i.EnvdObservation.Version = "9.9.9" },
		func(i *Instance) { i.EnvdObservation.Origin.OperationKey = "different-operation" },
	} {
		changed := i
		mutate(&changed)
		if _, known := changed.EnvdVersion(); known {
			t.Fatal("mutated execution retained observation applicability")
		}
	}
	encoded, err := json.Marshal(i)
	if err != nil || strings.Contains(string(encoded), fact.Version) || strings.Contains(string(encoded), "envdObservation") {
		t.Fatal("private observation escaped public instance JSON")
	}
}
