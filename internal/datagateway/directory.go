package datagateway

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// A directory is immutable once published. Only writers and Close take the lock;
// resolving a request never waits for another node's TLS material to load.
type nodeDirectory map[string]nodeEntry

type directoryState struct {
	nodes     nodeDirectory
	identity  *controlstreams.IdentityTopologySnapshot
	expiresAt time.Time // zero for non-stream or metadata-only directories
}

type nodeEntry struct {
	node   Node
	client *nodeagent.DataClient
}

func (g *Gateway) currentNodes() nodeDirectory {
	if d := g.directory.Load(); d != nil && g.identityFresh(d) {
		return d.nodes
	}
	return nil
}

// SetNodes atomically replaces the node directory. When the registry is enabled,
// it replaces only the registry entries, retaining the configured static pins.
// A failed update leaves the current directory in service.
func (g *Gateway) SetNodes(nodes []Node) error {
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	if g.control != nil {
		return errors.New("controller directory mode requires signed snapshots")
	}
	old := g.directory.Load()
	if old == nil {
		return errors.New("gateway is closed")
	}
	next, err := validateNodes(g.staticPins, nodes, g.clientConfig.ClusterID, g.clientConfig.GatewayIdentity)
	if err != nil {
		return err
	}
	if err := g.prepareNodes(old.nodes, next, nil); err != nil {
		return err
	}
	g.publishNodes(old.nodes, &directoryState{nodes: next})
	return nil
}

// prepareNodes runs during startup or under directoryMu, after validation.
func (g *Gateway) prepareNodes(old, next nodeDirectory, allowed func(*x509.Certificate) bool) error {
	cfg := g.clientConfig
	for tag, entry := range next {
		if entry.client != nil {
			continue
		}
		if prev, ok := old[tag]; ok && prev.node == entry.node {
			next[tag] = prev
			continue
		}
		n := entry.node
		cfg.NodeID, cfg.Incarnation, cfg.NodeIdentity, cfg.URL = n.ID, n.Incarnation, n.Identity, n.URL
		client, err := nodeagent.NewDataClientWithPeerPolicy(cfg, allowed)
		if err != nil {
			next.closeExcept(old)
			return err
		}
		entry.client = client
		next[tag] = entry
	}
	return nil
}

func (g *Gateway) publishNodes(old nodeDirectory, next *directoryState) {
	g.directory.Store(next)
	old.closeExcept(next.nodes)
}

// Retiring clients closes idle connections and revokes their active TCP tunnels.
func (d nodeDirectory) closeExcept(keep nodeDirectory) {
	for tag, entry := range d {
		if entry.client != nil && entry.client != keep[tag].client {
			entry.client.Close()
		}
	}
}
