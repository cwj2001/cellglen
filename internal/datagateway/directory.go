package datagateway

import (
	"errors"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// A directory is immutable once published. Only writers and Close take the lock;
// resolving a request never waits for another node's TLS material to load.
type nodeDirectory map[string]nodeEntry

type nodeEntry struct {
	node   Node
	client *nodeagent.DataClient
}

func (g *Gateway) currentNodes() nodeDirectory {
	if d := g.directory.Load(); d != nil {
		return *d
	}
	return nil
}

// SetNodes atomically replaces the node directory. When the registry is enabled,
// it replaces only the registry entries, retaining the configured static pins.
// A failed update leaves the current directory in service.
func (g *Gateway) SetNodes(nodes []Node) error {
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	old := g.currentNodes()
	if old == nil {
		return errors.New("gateway is closed")
	}
	next, err := validateNodes(g.staticPins, nodes, g.clientConfig.ClusterID, g.clientConfig.GatewayIdentity)
	if err != nil {
		return err
	}
	return g.installNodes(old, next)
}

// installNodes runs during startup or under directoryMu, after validation.
func (g *Gateway) installNodes(old, next nodeDirectory) error {
	cfg := g.clientConfig
	for tag, entry := range next {
		if prev, ok := old[tag]; ok && prev.node == entry.node {
			next[tag] = prev
			continue
		}
		n := entry.node
		cfg.NodeID, cfg.Incarnation, cfg.NodeIdentity, cfg.URL = n.ID, n.Incarnation, n.Identity, n.URL
		client, err := nodeagent.NewDataClient(cfg)
		if err != nil {
			next.closeExcept(old)
			return err
		}
		entry.client = client
		next[tag] = entry
	}
	g.directory.Store(&next)
	old.closeExcept(next)
	return nil
}

// DataClient.Close only retires idle connections, not in-flight streams.
func (d nodeDirectory) closeExcept(keep nodeDirectory) {
	for tag, entry := range d {
		if entry.client != nil && entry.client != keep[tag].client {
			entry.client.Close()
		}
	}
}
