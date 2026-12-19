package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
)

type journal struct {
	db          *sql.DB
	lock        *os.File
	incarnation string
	// Allows a journal-driver fault to report a lost commit acknowledgement.
	// Production uses sql.Tx.Commit directly.
	commitAdmission func(*sql.Tx) error

	// Leaf lock: Agent.mu -> SQLite connection -> cacheMu. Never enter
	// SQLite or take Agent.mu while holding cacheMu.
	cacheMu     sync.RWMutex
	cacheClosed bool
	cacheGen    uint64
	byID        map[string]cachedInstanceEntry
	idByRowID   map[int64]string
}

type cachedInstanceEntry struct {
	rowid int64
	inst  core.Instance
	phase string
}

// Each journal owns its hooks, including on replacement connections.
type journalConnector struct {
	driver *sqlite3.SQLiteDriver
	dsn    string
}

func (c *journalConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open(c.dsn)
}

func (c *journalConnector) Driver() driver.Driver { return c.driver }

func (j *journal) connectHook(conn *sqlite3.SQLiteConn) error {
	j.cacheMu.Lock()
	j.resetInstanceCache()
	j.cacheMu.Unlock()
	conn.RegisterUpdateHook(func(op int, _ string, table string, rowid int64) {
		if table != "bindings" {
			return
		}
		j.cacheMu.Lock()
		defer j.cacheMu.Unlock()
		// Invalidate before commit. A rollback just costs another miss.
		j.cacheGen++
		switch op {
		case sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_INSERT:
			if id, ok := j.idByRowID[rowid]; ok {
				delete(j.byID, id)
				delete(j.idByRowID, rowid)
			}
		}
	})
	return nil
}

// Caller holds cacheMu exclusively.
func (j *journal) resetInstanceCache() {
	j.cacheGen++
	clear(j.byID)
	clear(j.idByRowID)
}

// Journal custody binds the node's configured execution profile.
type journalCustody struct {
	ID, Cluster, Pool, Template, Controller string
	Worker                                  worker.Config
	PortMin, PortMax                        int
	HTTPPorts                               []int `json:",omitempty"`
}

func randomID() string {
	var b [24]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("system random unavailable")
	}
	return hex.EncodeToString(b[:])
}
func openJournal(c Config, pool string) (*journal, error) {
	if e := protectedDir(c.StateDir); e != nil {
		return nil, e
	}
	path := filepath.Join(c.StateDir, "agent.sqlite")
	recovery, e := journalRecoverySidecars(path)
	if e != nil {
		return nil, e
	}
	if _, e := os.Lstat(path); e != nil {
		if !os.IsNotExist(e) || len(recovery) != 0 {
			return nil, errors.New("cannot inspect original agent journal")
		}
	} else if len(recovery) == 0 {
		// Advisory refusal-only preflight avoids creating a missing authority lock
		// for a foreign format. It never authorizes the original writable open.
		if e := inspectJournalFormat(path, nil); e != nil {
			return nil, e
		}
	}
	lockFlags := os.O_RDWR | unix.O_NOFOLLOW
	if len(recovery) == 0 {
		lockFlags |= os.O_CREATE
	}
	lock, e := os.OpenFile(filepath.Join(c.StateDir, "agent.lock"), lockFlags, 0600)
	if e != nil {
		return nil, errors.New("cannot open agent lock")
	}
	fail := func(e error) (*journal, error) { lock.Close(); return nil, e }
	checked, e := privateFile(lock.Name())
	if e != nil {
		return fail(e)
	}
	checked.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return fail(errors.New("agent journal already in use"))
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return fail(errors.New("cannot open agent journal"))
	}
	f.Close()
	f, e = privateFile(path)
	if e != nil {
		return fail(e)
	}
	f.Close()
	// Acceptance always comes from this repeat under the acquired flock, never
	// from the advisory preflight. Recovery sidecars can make main headers stale
	// or uncommitted, so only SQLite recovery on a private copy decides format.
	recovery, e = journalRecoverySidecars(path)
	if e != nil {
		return fail(e)
	}
	e = inspectJournalFormat(path, recovery)
	if e != nil {
		return fail(e)
	}
	u := url.URL{Scheme: "file", Path: path}
	j := &journal{lock: lock}
	db := sql.OpenDB(&journalConnector{
		driver: &sqlite3.SQLiteDriver{ConnectHook: j.connectHook},
		dsn:    u.String() + "?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=10000&_txlock=immediate",
	})
	db.SetMaxOpenConns(1)
	j.db = db
	abort := func() (*journal, error) {
		j.close()
		return nil, errors.New("agent journal unavailable or identity changed")
	}
	if initializeCheckpointJournal(db) != nil {
		return abort()
	}

	custody := journalCustodyFor(c, pool)
	encodedIdentity, _ := json.Marshal(custody)
	identity := string(encodedIdentity)
	var inc, stored string
	e = db.QueryRow("SELECT incarnation,config FROM identity WHERE id=1").Scan(&inc, &stored)
	freshIdentity := errors.Is(e, sql.ErrNoRows)
	if !freshIdentity {
		if e != nil || inc == "" {
			return abort()
		}
		var previous journalCustody
		decoder := json.NewDecoder(strings.NewReader(stored))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&previous) != nil {
			return abort()
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			return abort()
		}
		if !reflect.DeepEqual(previous, custody) {
			return abort()
		}
	}
	// Validate full owner and declaration custody before adding read indexes.
	// Optional read indexes do not change journal execution authority.
	for _, index := range []string{diagnosticOperationsIndex, catalogBindingsIndex, diagnosticUnsettledOperationsIndex, diagnosticUnsettledBindingsIndex, createResultIntentCreateSubjectIndex, createResultIntentIDSubjectIndex, createResultInvalidIntentIndex} {
		if _, e = db.Exec("CREATE INDEX IF NOT EXISTS " + index); e != nil {
			return abort()
		}
	}
	if freshIdentity {
		inc = randomID()
		if _, e = db.Exec("INSERT INTO identity VALUES(1,?,?)", inc, identity); e != nil {
			return abort()
		}
		stored = identity
	}
	if stored != string(identity) {
		// Remove only obsolete delivery metadata from a matching existing
		// record; never initialize a new incarnation or drop live bindings.
		result, err := db.Exec("UPDATE identity SET config=? WHERE id=1 AND incarnation=? AND config=?", string(identity), inc, stored)
		if err != nil {
			return abort()
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return abort()
		}
	}
	j.incarnation = inc
	return j, nil
}

func (j *journal) close() error {
	j.cacheMu.Lock()
	j.cacheClosed = true
	j.resetInstanceCache()
	j.cacheMu.Unlock()
	return errors.Join(j.db.Close(), j.lock.Close())
}

func journalCustodyFor(c Config, pool string) journalCustody {
	execution := c.Worker
	execution.Templates = worker.NormalizeTemplates(c.Worker.Templates)
	apps := append([]int(nil), c.HTTPPorts...)
	slices.Sort(apps)
	return journalCustody{ID: c.ID, Cluster: c.ClusterID, Pool: pool, Template: c.TemplateID, Controller: c.ControllerIdentity, Worker: execution, PortMin: c.PortMin, PortMax: c.PortMax, HTTPPorts: apps}
}

func digest(c command) string {
	b, _ := json.Marshal(c)
	return digestPayload(b)
}
func digestPayload(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (j *journal) binding(id, kind string) ([]byte, string, error) {
	var b []byte
	var phase string
	e := j.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind=?", id, kind).Scan(&b, &phase)
	return b, phase, e
}
func (j *journal) instance(id string) (core.Instance, string, error) {
	b, p, e := j.binding(id, "instance")
	var i instanceDTO
	if e == nil {
		e = json.Unmarshal(b, &i)
	}
	return i.core(), p, e
}

// cachedInstance returns a read-only instance. Callers must not mutate its
// slices or maps, including those nested in its egress policy.
func (j *journal) cachedInstance(id string) (core.Instance, string, error) {
	j.cacheMu.RLock()
	if j.cacheClosed {
		j.cacheMu.RUnlock()
		return core.Instance{}, "", ErrClosed
	}
	if entry, ok := j.byID[id]; ok {
		j.cacheMu.RUnlock()
		return entry.inst, entry.phase, nil
	}
	gen := j.cacheGen
	j.cacheMu.RUnlock()

	var rowid int64
	var payload []byte
	var phase string
	if err := j.db.QueryRow("SELECT rowid, payload, phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&rowid, &payload, &phase); err != nil {
		return core.Instance{}, "", err
	}
	var dto instanceDTO
	if err := json.Unmarshal(payload, &dto); err != nil {
		return core.Instance{}, phase, err
	}
	inst := dto.core()

	// Scan releases the connection before decoding. A write or reconnect
	// since the miss must prevent this reader from repopulating stale data.
	j.cacheMu.Lock()
	if !j.cacheClosed && j.cacheGen == gen {
		if j.byID == nil {
			j.byID = make(map[string]cachedInstanceEntry)
			j.idByRowID = make(map[int64]string)
		}
		if old, ok := j.byID[id]; ok && old.rowid != rowid {
			delete(j.idByRowID, old.rowid)
		}
		if oldID, ok := j.idByRowID[rowid]; ok && oldID != id {
			delete(j.byID, oldID)
		}
		j.byID[id] = cachedInstanceEntry{rowid: rowid, inst: inst, phase: phase}
		j.idByRowID[rowid] = id
	}
	j.cacheMu.Unlock()
	return inst, phase, nil
}

func (j *journal) snapshot(id string) (core.Snapshot, string, error) {
	b, p, e := j.binding(id, "snapshot")
	var s snapshotDTO
	if e == nil {
		e = json.Unmarshal(b, &s)
	}
	return s.core(), p, e
}
func putBinding(tx *sql.Tx, id, kind string, value any, ports []core.PortMapping, phase string) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO bindings(id,kind,payload,phase) VALUES(?,?,?,?)", id, kind, b, phase); e != nil {
		return e
	}
	if kind == "instance" && (phase == "removed" || phase == "cancelled") {
		if _, err := tx.Exec("DELETE FROM integrity_fences WHERE id=?", id); err != nil {
			return err
		}
	}
	if kind == "instance" && phase != "removed" && phase != "cancelled" {
		return reservePortMappings(tx, id, ports)
	}
	return nil
}
