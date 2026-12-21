package server

import (
	"encoding/json"
	"maps"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// The journal already persists metadata on both local and remote nodes. Bind
// this grant to the allocated ID so snapshots and forks can't inherit it.
func tcpMetadata(metadata map[string]string, id string, ports []uint16) map[string]string {
	if metadata == nil {
		metadata = make(map[string]string, 1)
	} else {
		metadata = maps.Clone(metadata)
	}
	encoded, _ := json.Marshal(ports)
	metadata[guestproxy.TCPPortsMetadata] = id + ":" + string(encoded)
	return metadata
}

func publicMetadata(metadata map[string]string) map[string]string {
	_, tcp := metadata[guestproxy.TCPPortsMetadata]
	_, http := metadata[guestproxy.HTTPPortsMetadata]
	if tcp || http {
		metadata = maps.Clone(metadata)
		delete(metadata, guestproxy.TCPPortsMetadata)
		delete(metadata, guestproxy.HTTPPortsMetadata)
	}
	return metadata
}
