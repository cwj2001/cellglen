package store

import "github.com/cwj2001/cellglen/internal/core"

func validOwner(owner core.ExecutionOwner) bool {
	return owner.NodeID != "" && owner.Incarnation != "" && owner.Generation > 0 && owner.Generation <= 1<<63-1
}
