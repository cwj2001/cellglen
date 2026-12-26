package controlstreams

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestPolicyRollbackEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		parent, rollback, rev uint64
		valid                 bool
	}{
		{"declaration", 0, 0, 3, true},
		{"legacy copied declaration", 1, 0, 3, true},
		{"full rollback", 2, 2, 3, true},
		{"mismatched target", 1, 2, 3, false},
		{"missing parent", 0, 2, 3, false},
		{"self reference", 3, 3, 3, false},
		{"future reference", 3, 4, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := PolicyBundle{SchemaVersion: 1, ClusterID: "test", Scope: PolicyScope{Kind: ScopeCluster},
				Revision: tc.rev, ParentRevision: tc.parent, RollbackToRevision: tc.rollback}
			if err := ValidatePolicy(p); (err == nil) != tc.valid {
				t.Fatalf("ValidatePolicy: %v", err)
			}
		})
	}
}

func TestPolicyLogPreservesLegacyBundlesAndChecksRefresh(t *testing.T) {
	legacy := PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: 2, ParentRevision: 1,
		Scope: PolicyScope{Kind: ScopeCluster}, IssuedAt: time.Unix(1, 0).UTC(),
		DataPlane: &DataPlanePolicy{PublicAppPorts: []int{}}}
	legacyBytes, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var entry PolicyLogEntry
	if err := json.Unmarshal(legacyBytes, &entry); err != nil || entry.RefreshOnly || entry.ParentRevision != 1 ||
		entry.RollbackToRevision != 0 || entry.DataPlane == nil || entry.DataPlane.PublicAppPorts == nil || entry.DataPlane.StorageBindings != nil {
		t.Fatalf("legacy policy changed: %+v, %v", entry, err)
	}
	stored, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(stored, legacyBytes) {
		t.Fatalf("legacy journal serialization changed: %s -> %s, %v", legacyBytes, stored, err)
	}

	const refresh = `{"schemaVersion":1,"clusterId":"test","revision":3,"scope":{"kind":"cluster"},"refreshOnly":true}`
	if _, err := DecodePolicy([]byte(refresh), true); err == nil {
		t.Fatal("operator input accepted an internal refresh")
	}
	if err := json.Unmarshal([]byte(refresh), &entry); err != nil || !entry.RefreshOnly {
		t.Fatalf("stored refresh not recognized: %+v, %v", entry, err)
	}
	for _, bad := range []string{
		`{"schemaVersion":1,"clusterId":"test","revision":3,"scope":{"kind":"cluster"},"refreshOnly":true,"egressBrokerRoutes":[]}`,
		`{"schemaVersion":1,"clusterId":"test","revision":3,"scope":{"kind":"cluster"},"refreshOnly":true,"parentRevision":2,"rollbackToRevision":2}`,
		`{"schemaVersion":1,"clusterId":"test","revision":3,"scope":{"kind":"node","nodeId":"worker"},"refreshOnly":true}`,
	} {
		if json.Unmarshal([]byte(bad), &entry) == nil {
			t.Fatalf("stored refresh accepted a declaration or rollback: %s", bad)
		}
	}
}
