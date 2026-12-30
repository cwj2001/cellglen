package volumes

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	objectSweepInterval    = 10 * time.Minute
	objectSweepTimeout     = 30 * time.Second
	objectSweepGrace       = 48 * time.Hour
	objectSweepObjects     = 256
	objectSweepVolumes     = 32
	objectSweepMaxManifest = 256 << 20
)

type objectAccess uint8

const (
	objectDirect  objectAccess = iota // shared barrier across direct image I/O
	objectPublish                     // controller commits a node's prepared manifest
	objectDelete                      // exclusive barrier for prefix deletion
	objectSweep                       // skip locked volumes rather than wait
)

type objectVolumeCatalog interface {
	withObjectVolume(context.Context, string, objectAccess, func(Volume, func() ([]Attachment, error)) error) error
}

func (s *PostgresStore) withObjectVolume(ctx context.Context, id string, access objectAccess, run func(Volume, func() ([]Attachment, error)) error) error {
	// An object operation may outlast a lease's recorded expiry. Keep the
	// parent locked from the lease check through the last object request.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// An automatic rollback tied to ctx could release the lock while a
	// canceled object call is still unwinding. Keep custody until it returns.
	if _, err := conn.ExecContext(ctx, `BEGIN ISOLATION LEVEL READ COMMITTED`); err != nil {
		conn.Raw(func(any) error { return driver.ErrBadConn })
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := conn.ExecContext(cleanup, `ROLLBACK`); err != nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	lock := " FOR SHARE"
	switch access {
	case objectPublish, objectDelete:
		lock = " FOR UPDATE"
	case objectSweep:
		lock = " FOR UPDATE SKIP LOCKED"
	}
	v, err := scanVolume(conn.QueryRowContext(ctx, `SELECT `+volumeColumns+` FROM `+s.catalog+` WHERE id=$1`+lock, id))
	if err != nil {
		return err
	}
	return run(v, func() ([]Attachment, error) { return listVolumeAttachments(ctx, conn, id) })
}

func (s *SQLiteStore) withObjectVolume(ctx context.Context, id string, access objectAccess, run func(Volume, func() ([]Attachment, error)) error) error {
	// A file lock shared by all processes using this catalog avoids holding
	// SQLite's single writer slot while reading/writing an entire image.
	dir, err := openHostDir(s.objectLockDir, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &stat); err != nil {
		return err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 {
		return invalid("untrusted object lock directory")
	}
	f, err := openRegular(dir, shaHex([]byte(id))[:2], os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	defer f.Close()
	mode := unix.LOCK_SH | unix.LOCK_NB
	if access == objectSweep || access == objectDelete {
		mode = unix.LOCK_EX | unix.LOCK_NB
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(int(f.Fd()), mode)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		if access == objectSweep {
			return ErrVolumeBusy
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if access == objectPublish {
		// Only the broker's short commit needs a SQLite write reservation:
		// the file lock excludes GC but does not serialize lease transitions.
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		v, err := s.loadVolume(ctx, tx, id, 0)
		if err != nil {
			return err
		}
		return run(v, func() ([]Attachment, error) { return listVolumeAttachments(ctx, tx, id) })
	}
	v, err := s.GetVolume(ctx, id)
	if err != nil {
		return err
	}
	return run(v, func() ([]Attachment, error) { return s.ListAttachments(ctx, id) })
}

func (m *Manager) changeObjectImage(ctx context.Context, v Volume, change func(context.Context, Volume) error) error {
	if _, object := m.driver.(*ObjectStoreDriver); object {
		if catalog, ok := m.store.(objectVolumeCatalog); ok {
			access := objectDirect
			if v.State == VolumeStateDeleting {
				access = objectDelete
			}
			return catalog.withObjectVolume(ctx, v.ID, access, func(current Volume, _ func() ([]Attachment, error)) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if current.Revision != v.Revision || !current.CreatedAt.Equal(v.CreatedAt) || current.State != v.State {
					return ErrRevisionConflict
				}
				return change(ctx, v)
			})
		}
	}
	return change(ctx, v)
}

func (m *Manager) withObjectVolume(ctx context.Context, id string, run func(Volume, func() ([]Attachment, error)) error) error {
	if err := ValidateVolumeID(id); err != nil {
		return err
	}
	if _, object := m.driver.(*ObjectStoreDriver); object {
		if catalog, ok := m.store.(objectVolumeCatalog); ok {
			return catalog.withObjectVolume(ctx, id, objectDirect, run)
		}
		// A brokered catalog returns the volume and the authenticated
		// node's bindings together. Do not cache authority between calls.
		if broker, ok := m.store.(ObjectBroker); ok {
			v, bindings, err := broker.InspectNodeVolume(ctx, id)
			if err != nil {
				return err
			}
			return run(v, func() ([]Attachment, error) { return bindings, nil })
		}
	}
	v, err := m.Get(ctx, id)
	if err != nil {
		return err
	}
	return run(v, func() ([]Attachment, error) { return m.store.ListAttachments(ctx, id) })
}

type objectSweepCursor struct {
	catalog, next, object string
	volumeID              string
}

// RunObjectSweep runs until ctx is canceled. The caller must own the object
// prefix and catalog, and every image operation must use the same catalog.
// Leases are observed across the catalog, never just for the local node.
func (m *Manager) RunObjectSweep(ctx context.Context) {
	if !m.objectSweep {
		return
	}
	m.runObjectSweep(ctx, objectSweepInterval)
}

func (m *Manager) runObjectSweep(ctx context.Context, interval time.Duration) {
	d := m.driver.(*ObjectStoreDriver)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var cursor objectSweepCursor
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if ctx.Err() != nil {
				return
			}
			pass, cancel := context.WithTimeout(ctx, objectSweepTimeout)
			err := m.sweepObjectBatch(pass, d, &cursor)
			cancel()
			if err != nil && ctx.Err() == nil {
				// Object-store and DB errors can contain bucket names, keys,
				// request URLs and connection details; don't emit them.
				slog.WarnContext(ctx, "volume object sweep incomplete", "timedOut", errors.Is(err, context.DeadlineExceeded))
			}
		}
	}
}

func (m *Manager) sweepObjectBatch(ctx context.Context, d *ObjectStoreDriver, cursor *objectSweepCursor) error {
	catalog := m.store.(objectVolumeCatalog)
	for range objectSweepVolumes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cursor.volumeID == "" {
			page, err := m.store.ListVolumes(ctx, ListOptions{Limit: 1, Cursor: cursor.catalog})
			if err != nil {
				return err
			}
			if len(page.Volumes) == 0 {
				*cursor = objectSweepCursor{}
				return nil
			}
			cursor.volumeID, cursor.next = page.Volumes[0].ID, page.NextCursor
		}
		after := cursor.object
		cursor.object = ""
		err := catalog.withObjectVolume(ctx, cursor.volumeID, objectSweep, func(v Volume, attachments func() ([]Attachment, error)) error {
			if v.State != VolumeStateAvailable {
				return nil
			}
			confirm := func() error {
				leases, err := attachments()
				if err == nil && len(leases) != 0 {
					return ErrVolumeBusy
				}
				return err
			}
			if err := confirm(); err != nil {
				return err
			}
			var err error
			cursor.object, _, err = d.SweepOrphanedObjects(ctx, objectSweepAuthority{volume: v, confirm: confirm}, after, objectSweepGrace)
			return err
		})
		finished := cursor.object == "" || err != nil
		// Busy, absent and damaged volumes don't prevent other volumes from
		// making progress. The next cycle starts them again from the head.
		if finished {
			*cursor = objectSweepCursor{catalog: cursor.next}
		}
		if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrVolumeBusy) {
			return err
		}
		if finished && cursor.catalog == "" {
			return nil
		}
	}
	return nil
}

type objectSweepAuthority struct {
	volume  Volume
	confirm func() error
}

// SweepOrphanedObjects processes one bounded page of unreferenced objects for
// a catalog-confirmed idle volume. The caller holds its exclusive catalog
// barrier. Neither an unknown volume ID nor a missing/corrupt head authorizes
// deletion. The continuation is a listing hint, never authority.
func (d *ObjectStoreDriver) SweepOrphanedObjects(ctx context.Context, authority objectSweepAuthority, after string, gracePeriod time.Duration) (string, int, error) {
	v := authority.volume
	if authority.confirm == nil || ValidateVolumeID(v.ID) != nil || gracePeriod < 0 {
		return "", 0, invalid("object sweep")
	}
	prefix := d.prefix(v.ID)
	head, _, err := d.readHead(ctx, v.ID)
	if err != nil {
		return "", 0, err
	}
	if head.SizeBytes/mib != v.SizeMiB || head.FenceToken > v.FenceToken {
		return "", 0, ErrCorrupt
	}
	m, err := d.readManifest(ctx, head)
	if err != nil {
		return "", 0, err
	}
	live := make(map[string]struct{}, len(m.Chunks))
	for _, chunk := range m.Chunks {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		live[chunk.BlobKey] = struct{}{}
	}
	client, ok := d.cfg.Client.(objectPager)
	if !ok {
		return "", 0, ErrUnsupportedState
	}
	cutoff := time.Now().Add(-gracePeriod)
	// A lost or interrupted CAS can leave a young manifest referencing
	// deduplicated old chunks. Check ahead of the head before touching any
	// chunk page; a prefix listing page alone might not contain that manifest.
	manifestPrefix := prefix + "manifests/"
	pending, more, err := client.ListObjectsPage(ctx, manifestPrefix, head.ManifestKey, objectSweepObjects)
	if err != nil || more != "" {
		return "", 0, err
	}
	for _, obj := range pending {
		if !strings.HasPrefix(obj.Key, manifestPrefix) || obj.Key <= head.ManifestKey {
			return "", 0, ErrCorrupt
		}
		if obj.LastModified.IsZero() || !obj.LastModified.Before(cutoff) {
			return "", 0, nil
		}
	}
	objects, next, err := client.ListObjectsPage(ctx, prefix, after, objectSweepObjects)
	if err != nil {
		return "", 0, err
	}
	// Check the whole page before removing anything. Retain the head and
	// any unknown key layout, including non-volume data sharing the bucket.
	for _, obj := range objects {
		if !strings.HasPrefix(obj.Key, prefix) || obj.Key <= after {
			return "", 0, ErrCorrupt
		}
	}
	deleted := 0
	for _, obj := range objects {
		if err := ctx.Err(); err != nil {
			return "", deleted, err
		}
		if obj.LastModified.IsZero() || !obj.LastModified.Before(cutoff) || obj.Key == head.ManifestKey {
			continue
		}
		name := strings.TrimPrefix(obj.Key, prefix)
		if chunk, ok := strings.CutPrefix(name, "chunks/"); ok {
			if digest, valid := strings.CutSuffix(chunk, ".zst"); !valid || !objectDigest(digest) {
				continue
			}
			if _, ok := live[obj.Key]; ok {
				continue
			}
		} else if key, ok := strings.CutPrefix(name, "manifests/"); ok {
			var token, generation uint64
			if n, _ := fmt.Sscanf(key, "%d-%d.json", &token, &generation); n != 2 || generation == 0 || token > v.FenceToken || obj.Key != manifestKey(prefix, token, generation) {
				continue
			}
		} else {
			continue
		}
		// The object listing can take time. Recheck the catalog through its
		// held barrier so a broken session cannot authorize further deletes.
		if err := authority.confirm(); err != nil {
			return "", deleted, err
		}
		if err := d.cfg.Client.DeleteObject(ctx, obj.Key); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return "", deleted, err
		}
		deleted++
	}
	return next, deleted, ctx.Err()
}

func objectDigest(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	for i := range len(digest) {
		c := digest[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
