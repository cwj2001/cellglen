package volumes

import (
	"context"
	"errors"
)

var ErrAttachmentOwner = errors.New("attachment belongs to another node")

type attachmentNodeKey struct{}

// WithAttachmentNode restricts a node-originated mutation to that node's own
// binding. Recheck under the parent row lock: the binding may have changed
// since the controller's preliminary ownership lookup.
func WithAttachmentNode(ctx context.Context, nodeID string) context.Context {
	return context.WithValue(ctx, attachmentNodeKey{}, nodeID)
}

func checkAttachmentNode(ctx context.Context, nodeID string) error {
	if caller, ok := ctx.Value(attachmentNodeKey{}).(string); ok && caller != nodeID {
		return ErrAttachmentOwner
	}
	return nil
}
