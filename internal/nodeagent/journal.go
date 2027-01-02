package nodeagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

type journalAdmission struct {
	done       chan struct{}
	templateID string
}

type journal struct {
	db      *sql.DB
	readDB  *sql.DB
	batcher worker.SQLiteBatcher
	// Shared with admission's WAL view. Once set, even rollback or GC cannot clear it.
	importsMayExist *atomic.Bool
	// Agent.mu protects the interval between reservation and durable admission.
	admittingKeys   map[string]journalAdmission
	admittingIDs    map[string]chan struct{}
	createdOutcomes string
	lock            *os.File
	incarnation     string
	// Defer the entire update if it includes ports: openJournal runs before
	// the direct-peer capability is known.
	pendingPortCustody string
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

	catalogGen       uint64
	catalogInstances []catalogInstance
	catalogBindings  catalogCache[*catalogBinding]
	catalogLifetimes map[string]bool

	portsGen       uint64
	portCacheLimit int
	bindingPorts   map[string][]core.PortMapping

	obsAuthGen uint64
	obsAuth    catalogCache[cachedObservationAuth]

	egressSlots    map[int]egressSlotBinding
	egressSlotsGen uint64
}

type cachedInstanceEntry struct {
	rowid int64
	inst  core.Instance
	phase string
}

// The ordered index is instance-only. It never owns decoded payloads.
type catalogInstance struct {
	id, phase  string
	payloadLen int
	deadline   sql.NullInt64
}

// Both the original proof bytes and the decoded fields are read-only.
type catalogBinding struct {
	raw []byte
	dto instanceDTO
}

// Bound binding and observation caches independently by their source bytes.
// FIFO keeps the most recently loaded pages without any writes on a hit.
const catalogCacheBytes = 8 << 20

type catalogCharge struct {
	key  string
	size int
}

type catalogCache[T any] struct {
	entries map[string]T
	order   []catalogCharge
	bytes   int
}

func (c *catalogCache[T]) put(key string, value T, size int) {
	if _, ok := c.entries[key]; ok || size > catalogCacheBytes {
		return
	}
	if c.entries == nil {
		c.entries = make(map[string]T)
	}
	for c.bytes+size > catalogCacheBytes {
		old := c.order[0]
		delete(c.entries, old.key)
		c.bytes -= old.size
		c.order = c.order[1:]
	}
	c.entries[key] = value
	c.order = append(c.order, catalogCharge{key, size})
	c.bytes += size
}

type cachedObservationAuth struct {
	sid           string
	digest        string
	phase         string
	result        []byte
	intentPayload []byte
	hasSuspension bool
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
		if table == "checkpoint_imports" {
			j.latchCheckpointImports()
		}
		catalog := table == "bindings" || table == "deadlines"
		// Direct peers have no binding_ports rows to invalidate on pruning.
		ports := table == "binding_ports" || table == "bindings" && op == sqlite3.SQLITE_DELETE
		auth := table == "operations" || table == "intents" || table == "authority"
		if !catalog && !ports && !auth {
			return
		}
		j.cacheMu.Lock()
		defer j.cacheMu.Unlock()
		// Invalidate before commit. A rollback just costs another miss.
		if catalog {
			j.invalidateCatalogLocked()
		}
		if table == "operations" {
			j.catalogLifetimes = nil
		}
		if ports {
			j.invalidatePortsLocked()
		}
		if auth {
			j.invalidateObservationAuthLocked()
		}
		if table == "authority" {
			j.invalidateEgressSlotsLocked()
		}
		if table != "bindings" {
			return
		}
		j.cacheGen++
		j.catalogBindings = catalogCache[*catalogBinding]{}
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

func (j *journal) latchCheckpointImports() {
	if j.importsMayExist != nil {
		j.importsMayExist.Store(true)
	}
}

// Caller holds cacheMu exclusively.
func (j *journal) resetInstanceCache() {
	j.latchCheckpointImports()
	j.cacheGen++
	clear(j.byID)
	clear(j.idByRowID)
	j.catalogBindings = catalogCache[*catalogBinding]{}
	j.invalidateCatalogLocked()
	j.invalidatePortsLocked()
	j.invalidateObservationAuthLocked()
	j.invalidateEgressSlotsLocked()
}

func (j *journal) invalidateCatalogLocked() {
	j.catalogGen++
	j.catalogInstances = nil
	j.catalogLifetimes = nil
}

func (j *journal) invalidatePortsLocked() {
	j.portsGen++
	clear(j.bindingPorts)
}

func (j *journal) invalidateObservationAuthLocked() {
	j.obsAuthGen++
	j.obsAuth = catalogCache[cachedObservationAuth]{}
}

func (j *journal) invalidateEgressSlotsLocked() {
	j.egressSlotsGen++
	clear(j.egressSlots)
}

// Keep the accepted custody declaration for CreateResult's live tamper check.
// Only openJournal may distinguish operator tuning from a new identity.
type journalCustody struct {
	ID, Cluster, Pool, Template, Controller string
	Worker                                  worker.Config
	PortMin, PortMax                        int
	HTTPPorts                               []int  `json:",omitempty"`
	CgroupRoot                              string `json:",omitempty"`
}

// Only persisted v0.9.1 custody may contain Worker.sharedMemfd. Keep the
// exception out of worker.Config so it cannot leak into new configuration.
// The temporary Worker shadows the embedded field; only its Config survives.
func decodeJournalCustody(raw []byte, dst *journalCustody) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	if !checkPersistedFields(raw, nil, func(key string, _ bool) (string, bool) {
		// Every schema key is ASCII. Unicode simple folds (e.g. long s)
		// can alias a field in encoding/json without matching ToLower.
		for i := range len(key) {
			if key[i] >= utf8.RuneSelf {
				return "", false
			}
		}
		if key != "Worker" && strings.EqualFold(key, "Worker") ||
			key != "sharedMemfd" && strings.EqualFold(key, "sharedMemfd") {
			return "", false
		}
		return strings.ToLower(key), key != ""
	}) {
		return false
	}
	var stored struct {
		*journalCustody
		Worker struct {
			worker.Config
			SharedMemfd json.RawMessage `json:"sharedMemfd"`
		}
	}
	stored.journalCustody = dst
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&stored) != nil {
		return false
	}
	if mode := stored.Worker.SharedMemfd; mode != nil {
		switch string(mode) {
		case `""`, `"off"`, `"auto"`, `"on"`:
		default:
			return false
		}
	}
	dst.Worker = stored.Worker.Config
	return true
}

// Compare by exclusion: future execution settings stay pinned by default.
// A catalog addition needs no binding scan. A changed or removed entry must
// be unused by both live instances and retained snapshot forks.
func (old journalCustody) compatible(db *sql.DB, next journalCustody, allowedControllers []controlstreams.RoleIdentity) bool {
	if old.Controller != next.Controller && controlstreams.AllowsName(allowedControllers, old.Controller) && controlstreams.AllowsName(allowedControllers, next.Controller) {
		old.Controller = next.Controller
	}
	templates := old.Worker.Templates
	old.Worker.Templates = next.Worker.Templates
	old.Worker.OperationTimeoutSeconds = next.Worker.OperationTimeoutSeconds
	old.Worker.Balloon = next.Worker.Balloon
	old.Worker.SharedFS = next.Worker.SharedFS
	old.Worker.MemBackend = next.Worker.MemBackend
	old.Worker.UFFDHotset = next.Worker.UFFDHotset
	old.Worker.HelperSocket = next.Worker.HelperSocket
	old.Worker.WorkloadPidsMax = next.Worker.WorkloadPidsMax
	old.PortMin, old.PortMax, old.HTTPPorts = next.PortMin, next.PortMax, next.HTTPPorts
	if !reflect.DeepEqual(old, next) {
		return false
	}
	var changed []string
	for _, spec := range templates {
		if !slices.Contains(next.Worker.Templates, spec) {
			changed = append(changed, spec.ID)
		}
	}
	if len(changed) == 0 {
		return true
	}
	// Match templateRemovalRefusalLocked, checking all changes in one pass.
	ids, err := json.Marshal(changed)
	if err != nil {
		return false
	}
	var inUse bool
	err = db.QueryRow(`WITH dependencies AS (
 		SELECT CASE b.kind
 			WHEN 'instance' THEN json_extract(CAST(b.payload AS TEXT),'$.templateId')
 			WHEN 'snapshot' THEN json_extract(CAST(f.payload AS TEXT),'$.source.templateId')
 		END AS template FROM bindings b LEFT JOIN forks f ON f.id=b.id
 		WHERE b.phase NOT IN ('removed','cancelled')
 	) SELECT EXISTS(SELECT 1 FROM dependencies
 		WHERE template IS NULL OR template='' OR template IN (SELECT value FROM json_each(?)))`, string(ids)).Scan(&inUse)
	return err == nil && !inUse
}

func randomID() string {
	var b [24]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("system random unavailable")
	}
	return hex.EncodeToString(b[:])
}

const journalBusyTimeoutMS = "10000"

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
	j := &journal{lock: lock, portCacheLimit: max(1, c.MaxInstances)}
	db := sql.OpenDB(&journalConnector{
		driver: &sqlite3.SQLiteDriver{ConnectHook: j.connectHook},
		dsn:    u.String() + "?_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on&_busy_timeout=" + journalBusyTimeoutMS + "&_txlock=immediate",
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

	// The initial connect hook has run. Start from committed state; any later
	// connection or cache reset will conservatively set the latch.
	var importsExist bool
	if db.QueryRow("SELECT EXISTS(SELECT 1 FROM checkpoint_imports)").Scan(&importsExist) != nil {
		return abort()
	}
	j.importsMayExist = &atomic.Bool{}
	if importsExist {
		j.latchCheckpointImports()
	}

	custody := journalCustodyFor(c, pool)
	encodedIdentity, e := json.Marshal(custody)
	if e != nil {
		return abort()
	}
	identity := string(encodedIdentity)
	var inc, stored string
	e = db.QueryRow("SELECT incarnation,config FROM identity WHERE id=1").Scan(&inc, &stored)
	freshIdentity := errors.Is(e, sql.ErrNoRows)
	if !freshIdentity {
		if e != nil || inc == "" {
			return abort()
		}
		// v0.7.0 held the cgroup path only in the pool's runtimeCPU receipt.
		// Its already-verified root becomes an explicit pin on first reopen.
		previous := journalCustody{CgroupRoot: custody.CgroupRoot}
		if !decodeJournalCustody([]byte(stored), &previous) || !previous.compatible(db, custody, c.ControllerIdentities) {
			return abort()
		}
		if previous.PortMin != custody.PortMin || previous.PortMax != custody.PortMax || !slices.Equal(previous.HTTPPorts, custody.HTTPPorts) {
			j.pendingPortCustody = stored
			identity = stored // Do not rewrite a host-pool node's pin.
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
	if stored != identity {
		// Publish the full new declaration without rotating execution ownership.
		result, err := db.Exec("UPDATE identity SET config=? WHERE id=1 AND incarnation=? AND config=?", identity, inc, stored)
		if err != nil {
			return abort()
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return abort()
		}
	}
	outcomes := filepath.Join(c.StateDir, "outcomes")
	_, inspectErr := os.Lstat(outcomes)
	if inspectErr != nil && !os.IsNotExist(inspectErr) {
		return abort()
	}
	if protectedDir(outcomes) != nil || syncDirectory(c.StateDir) != nil {
		return abort()
	}
	if os.IsNotExist(inspectErr) {
		j.createdOutcomes = outcomes
	}
	j.readDB, e = worker.OpenSQLiteWALReader(u)
	if e != nil {
		return abort()
	}
	j.incarnation = inc
	return j, nil
}

// The WAL pool may see the last committed version during an in-flight write.
// Never repopulate a cache from such a read after the pre-commit update hook.
func (j *journal) reader() *sql.DB {
	if j.readDB != nil {
		return j.readDB
	}
	return j.db
}

func (j *journal) close() error {
	j.cacheMu.Lock()
	j.cacheClosed = true
	j.resetInstanceCache()
	j.cacheMu.Unlock()
	var readErr error
	if j.readDB != nil {
		readErr = j.readDB.Close()
	}
	dbErr := j.db.Close()
	// A journal opened only for maintenance need not leave an unused witness
	// directory behind. Rmdir cannot remove a file or any retained evidence.
	var dirErr error
	if j.createdOutcomes != "" {
		if err := unix.Rmdir(j.createdOutcomes); err != nil && err != unix.ENOTEMPTY && err != unix.ENOENT {
			dirErr = err
		}
	}
	return errors.Join(readErr, dbErr, dirErr, j.lock.Close())
}

// Keep the last accepted static declaration in the identity for old journals
// and CreateResult's tamper check. Only a direct engine may replace this pin.
func (a *Agent) settlePortCustody() error {
	// This is the first authority check with the matched engine, before
	// replaying queued work on either a standalone or embedded node.
	if fc, ok := a.engine.(*worker.Firecracker); ok {
		fc.ConfigureMemBackend()
	}
	j := a.journal
	if j.pendingPortCustody == "" {
		return nil
	}
	if a.directPeer == nil {
		return errors.New("agent journal unavailable or identity changed")
	}
	next, err := json.Marshal(journalCustodyFor(a.cfg, a.resources.Identity()))
	if err != nil {
		return err
	}
	// Upgraded direct-peer nodes may still own legacy host allocations.
	result, err := j.db.Exec(`UPDATE identity SET config=? WHERE id=1 AND incarnation=? AND config=?
 		AND NOT EXISTS(SELECT 1 FROM binding_ports WHERE host_port NOT BETWEEN ? AND ?)`,
		string(next), j.incarnation, j.pendingPortCustody, a.cfg.PortMin, a.cfg.PortMax)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("agent journal port custody changed")
	}
	j.pendingPortCustody = ""
	return nil
}

func journalCustodyFor(c Config, pool string) journalCustody {
	execution := c.Worker
	// This setting only governs fresh guest initialization. Omit it so the
	// v0.9.8 strict custody decoder can still reopen the journal.
	execution.WorkloadPidsMax = 0
	execution.Templates = worker.NormalizeTemplates(c.Worker.Templates)
	apps := append([]int(nil), c.HTTPPorts...)
	slices.Sort(apps)
	var root string
	if cpu := c.NodeResources.RuntimeCPU; cpu != nil {
		root = cpu.Root
	}
	return journalCustody{ID: c.ID, Cluster: c.ClusterID, Pool: pool, Template: c.TemplateID, Controller: c.ControllerIdentity, Worker: execution, PortMin: c.PortMin, PortMax: c.PortMax, HTTPPorts: apps, CgroupRoot: root}
}

func digest(c command) string {
	b, _ := json.Marshal(c)
	return digestPayload(b)
}
func digestPayload(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (j *journal) binding(ctx context.Context, id, kind string) ([]byte, string, error) {
	var b []byte
	var phase string
	e := j.reader().QueryRowContext(ctx, "SELECT payload,phase FROM bindings WHERE id=? AND kind=?", id, kind).Scan(&b, &phase)
	return b, phase, e
}
func (j *journal) instance(id string) (core.Instance, string, error) {
	return j.instanceContext(context.Background(), id)
}
func (j *journal) instanceContext(ctx context.Context, id string) (core.Instance, string, error) {
	i, phase, _, err := j.instanceWithPayload(ctx, id)
	return i, phase, err
}

func (j *journal) instanceWithPayload(ctx context.Context, id string) (core.Instance, string, []byte, error) {
	b, p, e := j.binding(ctx, id, "instance")
	var i instanceDTO
	if e == nil {
		e = json.Unmarshal(b, &i)
	}
	return i.core(), p, b, e
}

// cachedInstance returns a read-only instance. Callers must not mutate its
// slices or maps, including those nested in its egress policy.
func (j *journal) cachedInstance(ctx context.Context, id string) (core.Instance, string, error) {
	if err := ctx.Err(); err != nil {
		return core.Instance{}, "", err
	}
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
	if err := j.db.QueryRowContext(ctx, "SELECT rowid, payload, phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&rowid, &payload, &phase); err != nil {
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

// cachedEgressSlot returns applied identity, not a live authorization decision.
func (j *journal) cachedEgressSlot(ctx context.Context, slot int) (egressSlotBinding, bool) {
	j.cacheMu.RLock()
	if j.cacheClosed || ctx.Err() != nil {
		j.cacheMu.RUnlock()
		return egressSlotBinding{}, false
	}
	if binding, ok := j.egressSlots[slot]; ok {
		j.cacheMu.RUnlock()
		return binding, true
	}
	gen := j.egressSlotsGen
	j.cacheMu.RUnlock()

	// Only the serialized writer sees the outcome of any transaction whose
	// pre-commit hook invalidated this entry. The WAL pool may still see it.
	var payload []byte
	var binding egressSlotBinding
	if j.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", "egressSlot:"+strconv.Itoa(slot)).Scan(&payload) != nil ||
		strictPersisted(payload, &binding) != nil || binding.Version != 1 || binding.Receipt.Validate() != nil {
		return egressSlotBinding{}, false
	}

	j.cacheMu.Lock()
	if !j.cacheClosed && j.egressSlotsGen == gen {
		if j.egressSlots == nil {
			j.egressSlots = make(map[int]egressSlotBinding)
		}
		j.egressSlots[slot] = binding
	}
	j.cacheMu.Unlock()
	return binding, true
}

const catalogInstanceFilter = `b.kind='instance' AND b.phase IN ('ready','paused','hibernated','remote-hibernated')`

func (j *journal) cachedCatalogInstances(ctx context.Context) ([]catalogInstance, error) {
	j.cacheMu.RLock()
	if j.cacheClosed {
		j.cacheMu.RUnlock()
		return nil, ErrClosed
	}
	if entries := j.catalogInstances; entries != nil {
		j.cacheMu.RUnlock()
		return entries, nil
	}
	gen := j.catalogGen
	j.cacheMu.RUnlock()

	// octet_length reads the SQLite record header, not the payload, and
	// counts bytes even for a binding stored with TEXT affinity.
	rows, err := j.db.QueryContext(ctx, `
		SELECT b.id, b.phase, octet_length(b.payload), d.expires
		FROM bindings b LEFT JOIN deadlines d ON d.id=b.id
		WHERE `+catalogInstanceFilter+` ORDER BY b.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make([]catalogInstance, 0)
	var entry catalogInstance
	for rows.Next() {
		if err := rows.Scan(&entry.id, &entry.phase, &entry.payloadLen, &entry.deadline); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	j.cacheMu.Lock()
	if !j.cacheClosed && j.catalogGen == gen {
		j.catalogInstances = entries
	}
	j.cacheMu.Unlock()
	return entries, nil
}

// Only a missing or elapsed deadline needs the lifetimeSet exception. Keep
// this set separate so operation writes never discard the ordered index.
func (j *journal) cachedCatalogLifetimes(ctx context.Context) (map[string]bool, error) {
	j.cacheMu.RLock()
	if ids := j.catalogLifetimes; ids != nil {
		j.cacheMu.RUnlock()
		return ids, nil
	}
	gen, authGen := j.catalogGen, j.obsAuthGen
	j.cacheMu.RUnlock()

	rows, err := j.db.QueryContext(ctx, `SELECT b.id FROM bindings b WHERE `+catalogInstanceFilter+`
		AND EXISTS(SELECT 1 FROM operations o WHERE o.sid=b.id AND o.key GLOB 'lifetimeSet:*')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make(map[string]bool)
	var id string
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	j.cacheMu.Lock()
	if !j.cacheClosed && j.catalogGen == gen && j.obsAuthGen == authGen {
		j.catalogLifetimes = ids
	}
	j.cacheMu.Unlock()
	return ids, nil
}

type catalogItem struct {
	*catalogInstance
	binding *catalogBinding
}

// Fetch just the misses in one ordered query, then release the connection
// before decoding or reading any of the observation proof inputs.
func (j *journal) loadCatalogBindings(ctx context.Context, page []catalogItem) error {
	j.cacheMu.RLock()
	gen := j.cacheGen
	var missing []*catalogItem
	for n := range page {
		item := &page[n]
		item.binding = j.catalogBindings.entries[item.id]
		if item.binding == nil {
			if missing == nil {
				missing = make([]*catalogItem, 0, len(page)-n)
			}
			missing = append(missing, item)
		}
	}
	j.cacheMu.RUnlock()
	if len(missing) == 0 {
		return nil
	}

	ids := make([]any, len(missing))
	for n, item := range missing {
		ids[n] = item.id
	}
	rows, err := j.db.QueryContext(ctx, `SELECT id,phase,payload FROM bindings
		WHERE kind='instance' AND id IN (?`+strings.Repeat(",?", len(ids)-1)+`) ORDER BY id`, ids...)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	var id, phase string
	for rows.Next() {
		item := missing[n]
		b := new(catalogBinding)
		if err := rows.Scan(&id, &phase, &b.raw); err != nil {
			return err
		}
		if id != item.id || phase != item.phase || len(b.raw) != item.payloadLen {
			return errors.New("catalog binding changed")
		}
		item.binding = b
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n != len(missing) {
		return sql.ErrNoRows
	}
	for _, item := range missing {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := json.Unmarshal(item.binding.raw, &item.binding.dto); err != nil {
			return err
		}
	}
	j.cacheMu.Lock()
	if !j.cacheClosed && j.cacheGen == gen {
		for _, item := range missing {
			j.catalogBindings.put(item.id, item.binding, item.payloadLen)
		}
	}
	j.cacheMu.Unlock()
	return nil
}

func (j *journal) cachedBindingPorts(ctx context.Context, id string) ([]core.PortMapping, error) {
	j.cacheMu.RLock()
	if j.cacheClosed {
		j.cacheMu.RUnlock()
		return nil, ErrClosed
	}
	if ports, ok := j.bindingPorts[id]; ok {
		j.cacheMu.RUnlock()
		return ports, nil
	}
	gen := j.portsGen
	j.cacheMu.RUnlock()

	// A WAL miss concurrent with the writer may precede COMMIT but follow
	// its invalidation hook. Such reads are safe to use, not to cache.
	cacheable := j.db.Stats().InUse == 0
	ports, err := scanBindingPorts(j.reader().QueryContext(ctx, bindingPortsQuery, id))
	if err != nil || !cacheable {
		return ports, err
	}
	j.cacheMu.Lock()
	if !j.cacheClosed && j.portsGen == gen {
		if j.bindingPorts == nil {
			j.bindingPorts = make(map[string][]core.PortMapping)
		} else if len(j.bindingPorts) >= j.portCacheLimit {
			// Empty reservations count too, including during terminal retention.
			for old := range j.bindingPorts {
				delete(j.bindingPorts, old)
				break
			}
		}
		j.bindingPorts[id] = ports
	}
	j.cacheMu.Unlock()
	return ports, nil
}

func (j *journal) cachedObservationAuthority(ctx context.Context, opKey string) (cachedObservationAuth, error) {
	j.cacheMu.RLock()
	if j.cacheClosed {
		j.cacheMu.RUnlock()
		return cachedObservationAuth{}, ErrClosed
	}
	if v, ok := j.obsAuth.entries[opKey]; ok {
		j.cacheMu.RUnlock()
		return v, nil
	}
	gen := j.obsAuthGen
	j.cacheMu.RUnlock()

	var v cachedObservationAuth
	cacheable := j.db.Stats().InUse == 0
	err := j.reader().QueryRowContext(ctx, `
		SELECT o.sid,o.digest,o.phase,o.result,t.payload,
		       EXISTS(SELECT 1 FROM authority WHERE key='suspension:'||o.sid)
		FROM operations o JOIN intents t ON t.key=o.key WHERE o.key=?`, opKey).
		Scan(&v.sid, &v.digest, &v.phase, &v.result, &v.intentPayload, &v.hasSuspension)
	if err != nil {
		return cachedObservationAuth{}, err
	}
	if !cacheable {
		return v, nil
	}

	j.cacheMu.Lock()
	if !j.cacheClosed && j.obsAuthGen == gen {
		j.obsAuth.put(opKey, v, len(opKey)+len(v.sid)+len(v.digest)+len(v.phase)+len(v.result)+len(v.intentPayload))
	}
	j.cacheMu.Unlock()
	return v, nil
}

func (j *journal) snapshot(id string) (core.Snapshot, string, error) {
	return j.snapshotContext(context.Background(), id)
}
func (j *journal) snapshotContext(ctx context.Context, id string) (core.Snapshot, string, error) {
	b, p, e := j.binding(ctx, id, "snapshot")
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
