// Package egressaudit stores bounded observations, never network authority.
package egressaudit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	_ "github.com/mattn/go-sqlite3"
)

const (
	MaxRecords         = 100000
	maxPageCount       = 12288 // 48 MiB with 4 KiB pages
	maxRetainedPages   = 10240 // 40 MiB soft ring-buffer budget; leaves 8 MiB headroom below maxPageCount
	minFreePagesForCap = 32    // 128 KiB free-page headroom when file is already at maxPageCount
	capacityEvictBatch = 256
	capacityEvictLoops = 4
)

var ErrInvalidCursor = errors.New("invalid audit cursor")

const MaxPage = 100
const Retention = 24 * time.Hour

// BrokerObservation captures strictly non-secret metadata from a host-side
// transparent credential broker decision. It NEVER carries secrets, secretFile
// paths, placeholders, headers, query parameters, or bodies.
type BrokerObservation struct {
	Host   string `json:"host,omitempty"`
	Port   uint16 `json:"port,omitempty"`
	Method string `json:"method,omitempty"`
	Status int    `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// DNSObservation contains only a sanitized name and finite refusal metadata.
type DNSObservation struct {
	QName  string `json:"qname,omitempty"`
	QType  string `json:"qtype,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Record contains no packet payload or application identity. Ports are absent
// when the bounded header cannot establish a tuple.
type Record struct {
	ID           int64              `json:"id"`
	SandboxID    string             `json:"sandboxID"`
	Owner        string             `json:"owner"`
	Slot         int                `json:"slot"`
	Birth        string             `json:"birth"`
	BootID       string             `json:"bootID"`
	PolicyDigest string             `json:"policyDigest"`
	Generation   uint32             `json:"generation"`
	Kind         string             `json:"kind"`
	Packet       nflog.Packet       `json:"packet"`
	Verdict      string             `json:"verdict"`
	RuleID       string             `json:"ruleID"`
	Class        string             `json:"class"`
	Broker       *BrokerObservation `json:"broker,omitempty"`
	DNS          *DNSObservation    `json:"dns,omitempty"`
	First        time.Time          `json:"firstObservedAt"`
	Last         time.Time          `json:"lastObservedAt"`
	Count        uint64             `json:"observedCount"`
	Epoch        string             `json:"lossEpoch"`
}

type LossInterval struct {
	Reason         string    `json:"reason"`
	Since          time.Time `json:"since"`
	Epoch          string    `json:"epoch"`
	LostCountKnown bool      `json:"lostCountKnown"`
}
type Counters struct {
	Queue                uint64         `json:"collectorQueueDroppedRecords"`
	PersistenceAvailable bool           `json:"persistenceAvailable"`
	Decode               uint64         `json:"decodeDroppedRecords"`
	Store                uint64         `json:"storeDroppedRecords"`
	Kernel               uint64         `json:"kernelSequenceGaps"`
	Suppressed           uint64         `json:"suppressedPacketEvents"`
	Evicted              uint64         `json:"evictedRecords"`
	Deduplicated         uint64         `json:"deduplicatedRecords"`
	DedupEvicted         uint64         `json:"dedupEvictions"`
	Unknown              uint64         `json:"unknownIntervals"`
	IncompleteSince      *time.Time     `json:"incompleteSince,omitempty"`
	Intervals            []LossInterval `json:"lossIntervals,omitempty"`
	DeniedPackets        uint64         `json:"deniedPackets"`
	DomainSetFull        uint64         `json:"domainSetFullRefusals"`
}

type Page struct {
	Version               int      `json:"version"`
	Records               []Record `json:"records"`
	NextCursor            string   `json:"nextCursor,omitempty"`
	LowWatermark          int64    `json:"retainedLowWatermark"`
	Gap                   bool     `json:"gap"`
	LostCountKnown        bool     `json:"lostCountKnown"`
	AttachmentUnavailable bool     `json:"attachmentUnavailable,omitempty"`
	Counters              Counters `json:"counters"`
}

type Store struct {
	db                *sql.DB
	mu                sync.Mutex
	counterMu         sync.Mutex
	counters          Counters
	key               [32]byte
	epoch             string
	persistenceFailed bool
	softPageLimit     int
	hardPageLimit     int
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("audit directory must be private")
	}
	path := filepath.Join(dir, "egress-audit.sqlite")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		err = f.Close()
	} else if os.IsExist(err) {
		info, err = os.Lstat(path)
		if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
			err = errors.New("audit file must be private and regular")
		}
	}
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=1000&_journal_mode=DELETE&_synchronous=NORMAL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, softPageLimit: maxRetainedPages, hardPageLimit: maxPageCount}
	if _, err = rand.Read(s.key[:]); err != nil {
		db.Close()
		return nil, err
	}
	s.epoch = base64.RawURLEncoding.EncodeToString(s.key[:16])
	// DELETE journaling bounds sidecars to one bounded transaction; max_page_count
	// bounds the database to 48 MiB, leaving rollback-journal headroom below 128 MiB.
	_, err = db.Exec(`PRAGMA page_size=4096; PRAGMA max_page_count=12288; CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY AUTOINCREMENT,sandbox TEXT NOT NULL,last INTEGER NOT NULL,body BLOB NOT NULL); CREATE INDEX IF NOT EXISTS audit_sandbox ON records(sandbox,id); CREATE INDEX IF NOT EXISTS audit_expiry ON records(last,id); CREATE TABLE IF NOT EXISTS metadata(id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	var b []byte
	err = db.QueryRow("SELECT body FROM metadata WHERE id=1").Scan(&b)
	if err == nil {
		if err = json.Unmarshal(b, &s.counters); err != nil {
			db.Close()
			return nil, err
		}
	} else if err != sql.ErrNoRows {
		db.Close()
		return nil, err
	}
	s.Loss("restart", 0, time.Now().UTC())
	probe, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = s.CheckPersistence(probe)
	cancel()
	return s, nil
}
func (s *Store) Epoch() string { return s.epoch }
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.checkpoint()
	s.counterMu.Lock()
	s.counters.PersistenceAvailable = false
	s.counterMu.Unlock()
	return errors.Join(err, s.db.Close())
}
func (s *Store) Snapshot() Counters {
	s.counterMu.Lock()
	defer s.counterMu.Unlock()
	c := s.counters
	c.Intervals = append([]LossInterval(nil), c.Intervals...)
	return c
}
func (s *Store) checkpoint() error {
	b, _ := json.Marshal(s.Snapshot())
	_, err := s.db.Exec("INSERT INTO metadata VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", b)
	if err != nil {
		s.persistenceUnavailable()
	}
	return err
}
func (s *Store) Loss(reason string, n uint64, at time.Time) {
	s.counterMu.Lock()
	defer s.counterMu.Unlock()
	switch reason {
	case "collector_queue":
		s.counters.Queue += n
	case "decode":
		s.counters.Decode += n
	case "store":
		s.counters.Store += n
	case "kernel_sequence":
		s.counters.Kernel += n
	case "suppressed":
		s.counters.Suppressed += n
	case "denied_packets":
		s.counters.DeniedPackets += n
	case "domain_set_full":
		s.counters.DomainSetFull += n
	case "dedup":
		s.counters.Deduplicated += n
	case "dedup_eviction":
		s.counters.DedupEvicted += n
	default:
		s.counters.Unknown++
		if at.IsZero() {
			at = time.Now().UTC()
		}
		if s.counters.IncompleteSince == nil {
			t := at.UTC()
			s.counters.IncompleteSince = &t
		}
		if len(s.counters.Intervals) == 64 {
			copy(s.counters.Intervals, s.counters.Intervals[1:])
			s.counters.Intervals = s.counters.Intervals[:63]
		}
		s.counters.Intervals = append(s.counters.Intervals, LossInterval{Reason: reason, Since: at.UTC(), Epoch: s.epoch})
	}
}
func (s *Store) Put(ctx context.Context, r Record) (id int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	if len(b) > 4096 {
		return 0, errors.New("audit record exceeds bound")
	}
	defer func() {
		if err != nil {
			s.persistenceUnavailable()
		}
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id = 0
	var capEvicted int64
	if r.ID != 0 {
		res, e := tx.ExecContext(ctx, "UPDATE records SET last=?,body=? WHERE id=?", r.Last.UnixNano(), b, r.ID)
		if e != nil {
			return 0, e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return 0, e
		}
		if n > 0 {
			id = r.ID
		}
	}
	if id == 0 {
		capEvicted, err = s.evictForCapacityLocked(ctx, tx)
		if err != nil {
			return 0, err
		}
		res, e := tx.ExecContext(ctx, "INSERT INTO records(sandbox,last,body) VALUES(?,?,?)", r.SandboxID, r.Last.UnixNano(), b)
		if e != nil {
			return 0, e
		}
		id, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM records WHERE last < ? OR id <= (SELECT COALESCE(MAX(id),0)-? FROM records)`, time.Now().Add(-Retention).UnixNano(), MaxRecords)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	evicted := capEvicted + n
	c := s.Snapshot()
	c.Evicted += uint64(evicted)
	b, _ = json.Marshal(c)
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", b); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	s.counterMu.Lock()
	s.counters.Evicted += uint64(evicted)
	s.counterMu.Unlock()
	return id, nil
}

// evictForCapacityLocked keeps normal audit retention bounded inside the soft
// page budget (below maxPageCount) by evicting oldest records in bounded
// batches. External capacity failures below softPageLimit (e.g., disk full)
// still fail closed via SQLite capacity checks.
func (s *Store) evictForCapacityLocked(ctx context.Context, tx *sql.Tx) (int64, error) {
	soft := s.softPageLimit
	hard := s.hardPageLimit
	if soft <= 0 {
		soft = maxRetainedPages
	}
	if hard <= 0 {
		hard = maxPageCount
	}
	var total int64
	for range capacityEvictLoops {
		var pageCount, freelistCount int
		if err := tx.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
			return total, err
		}
		if err := tx.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelistCount); err != nil {
			return total, err
		}
		usedPages := pageCount - freelistCount
		if usedPages < soft && (pageCount < hard || freelistCount >= minFreePagesForCap) {
			return total, nil
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM records WHERE id IN (SELECT id FROM records ORDER BY id LIMIT ?)", capacityEvictBatch)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}
func (s *Store) cursor(sandbox string, id int64) string {
	body := fmt.Sprintf("%s\x00%d", sandbox, id)
	m := hmac.New(sha256.New, s.key[:])
	m.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString([]byte(body)) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func (s *Store) Query(ctx context.Context, sandbox, cursor string, limit int) (Page, error) {
	return s.QueryScoped(ctx, sandbox, cursor, limit, sandbox)
}
func (s *Store) QueryScoped(ctx context.Context, sandbox, cursor string, limit int, scope string) (Page, error) {
	p := Page{Version: 1, Records: []Record{}}
	if sandbox == "" || len(sandbox) > 256 || limit < 0 || limit > MaxPage || len(cursor) > 2048 {
		return p, errors.New("invalid audit query")
	}
	if limit == 0 {
		limit = 25
	}
	var after int64
	if cursor != "" {
		parts := strings.Split(cursor, ".")
		if len(parts) != 2 {
			return p, ErrInvalidCursor
		}
		b, e := base64.RawURLEncoding.DecodeString(parts[0])
		if e != nil {
			return p, ErrInvalidCursor
		}
		v := strings.Split(string(b), "\x00")
		if len(v) != 2 || v[0] != scope {
			return p, ErrInvalidCursor
		}
		after, e = strconv.ParseInt(v[1], 10, 64)
		if e != nil || after < 0 || !hmac.Equal([]byte(s.cursor(scope, after)), []byte(cursor)) {
			return p, ErrInvalidCursor
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p.Counters = s.Snapshot()
	p.LostCountKnown = p.Counters.Unknown == 0
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MIN(id),0) FROM records WHERE sandbox=? AND last>=?", sandbox, time.Now().Add(-Retention).UnixNano()).Scan(&p.LowWatermark); err != nil {
		return p, err
	}
	p.Gap = after > 0 && (p.LowWatermark == 0 || after < p.LowWatermark)
	rows, err := s.db.QueryContext(ctx, "SELECT id,body FROM records WHERE sandbox=? AND id>? AND last>=? ORDER BY id LIMIT ?", sandbox, after, time.Now().Add(-Retention).UnixNano(), limit+1)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var r Record
		var b []byte
		var id int64
		if err = rows.Scan(&id, &b); err != nil {
			return p, err
		}
		if len(p.Records) == limit || size+len(b) > 48000 {
			if len(p.Records) > 0 {
				p.NextCursor = s.cursor(scope, p.Records[len(p.Records)-1].ID)
			}
			break
		}
		if err = json.Unmarshal(b, &r); err != nil {
			return p, err
		}
		r.ID = id
		p.Records = append(p.Records, r)
		size += len(b)
	}
	return p, rows.Err()
}
