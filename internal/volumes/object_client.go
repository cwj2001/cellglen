package volumes

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

type PutOptions struct {
	ContentType string
	IfNoneMatch string // "*" creates only when absent
	IfMatch     string // unquoted ETag
}

type ObjectInfo struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

// ObjectClient returns the ETag belonging to the bytes read, not a later stat.
// Conditional writes must be atomic and report ErrPreconditionFailed on races.
type ObjectClient interface {
	PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error)
	GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	StatObject(ctx context.Context, key string) (ObjectInfo, error)
	DeleteObject(ctx context.Context, key string) error
	ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error)
}

// Sweep and deletion need bounded, lexically ordered pages, not a full listing.
// When more objects exist, the cursor is the last returned key. It remains
// usable after the objects in that page have been deleted.
type objectPager interface {
	ListObjectsPage(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, string, error)
}

type objectBatchDeleter interface {
	DeleteObjects(ctx context.Context, keys []string) error
}

func (c *MemoryObjectClient) ListObjectsPage(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	objects := make([]ObjectInfo, 0, limit+1)
	for key, obj := range c.objects {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if key <= after || !strings.HasPrefix(key, prefix) {
			continue
		}
		pos, _ := slices.BinarySearchFunc(objects, key, func(info ObjectInfo, k string) int { return strings.Compare(info.Key, k) })
		if pos > limit {
			continue
		}
		if len(objects) > limit {
			objects = objects[:limit]
		}
		objects = slices.Insert(objects, pos, obj.info)
	}
	if len(objects) > limit {
		return objects[:limit], objects[limit-1].Key, nil
	}
	return objects, "", ctx.Err()
}

type memoryObject struct {
	info ObjectInfo
	data []byte
}

// MemoryObjectClient stores immutable byte slices. Open readers retain the
// version they observed even if another goroutine overwrites or deletes it.
type MemoryObjectClient struct {
	mu      sync.RWMutex
	objects map[string]memoryObject
	clock   func() time.Time
}

var _ ObjectClient = (*MemoryObjectClient)(nil)

func NewMemoryObjectClient() *MemoryObjectClient { return &MemoryObjectClient{} }

func (c *MemoryObjectClient) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}
	if size < 0 || key == "" {
		return ObjectInfo{}, invalid("object key or size")
	}
	data, err := io.ReadAll(io.LimitReader(r, size+1))
	if err != nil {
		return ObjectInfo{}, err
	}
	if int64(len(data)) != size {
		return ObjectInfo{}, invalid("object size")
	}
	info := ObjectInfo{Key: key, Size: size, ETag: shaHex(data)}
	c.mu.Lock()
	defer c.mu.Unlock()
	old, exists := c.objects[key]
	if opts.IfNoneMatch != "" && exists && (opts.IfNoneMatch == "*" || opts.IfNoneMatch == old.info.ETag) {
		return ObjectInfo{}, ErrPreconditionFailed
	}
	if opts.IfMatch != "" && (!exists || (opts.IfMatch != "*" && opts.IfMatch != old.info.ETag)) {
		return ObjectInfo{}, ErrPreconditionFailed
	}
	if c.objects == nil {
		c.objects = make(map[string]memoryObject)
	}
	now := c.clock
	if now == nil {
		now = time.Now
	}
	info.LastModified = now().UTC()
	c.objects[key] = memoryObject{info: info, data: data}
	return info, nil
}

func (c *MemoryObjectClient) lookup(ctx context.Context, key string) (memoryObject, error) {
	if err := ctx.Err(); err != nil {
		return memoryObject{}, err
	}
	c.mu.RLock()
	obj, ok := c.objects[key]
	c.mu.RUnlock()
	if !ok {
		return memoryObject{}, ErrNotFound
	}
	return obj, nil
}

func (c *MemoryObjectClient) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	obj, err := c.lookup(ctx, key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	return io.NopCloser(bytes.NewReader(obj.data)), obj.info, nil
}

func (c *MemoryObjectClient) StatObject(ctx context.Context, key string) (ObjectInfo, error) {
	obj, err := c.lookup(ctx, key)
	return obj.info, err
}

func (c *MemoryObjectClient) DeleteObject(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.objects[key]; !ok {
		return ErrNotFound
	}
	delete(c.objects, key)
	return nil
}

func (c *MemoryObjectClient) ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var objects []ObjectInfo
	c.mu.RLock()
	for k, obj := range c.objects {
		if strings.HasPrefix(k, prefix) {
			objects = append(objects, obj.info)
		}
	}
	c.mu.RUnlock()
	slices.SortFunc(objects, func(a, b ObjectInfo) int { return strings.Compare(a.Key, b.Key) })
	return objects, nil
}
