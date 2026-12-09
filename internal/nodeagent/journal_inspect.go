package nodeagent

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errJournalFormat = errors.New("agent journal schema requires offline migration; existing rows retained")

const maxJournalInspectionBytes int64 = 1 << 30
const journalInspectionHeadroom int64 = 64 << 10

type journalInspectionSource struct {
	file   *os.File
	info   os.FileInfo
	suffix string
}

// Header inspection may refuse a clean foreign format, but a nonempty version-0
// database needs a private-copy schema inspection: page count is not object count.
func inspectJournalHeader(path string) (needsSchemaCopy bool, err error) {
	file, err := privateFile(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, errors.New("cannot inspect agent journal header")
	}
	if info.Size() == 0 {
		return false, nil
	}
	var header [100]byte
	if _, err := io.ReadFull(file, header[:]); err != nil || string(header[:16]) != "SQLite format 3\x00" {
		return false, errors.New("invalid agent journal SQLite header")
	}
	pageSize := uint32(binary.BigEndian.Uint16(header[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || info.Size()%int64(pageSize) != 0 {
		return false, errors.New("invalid agent journal SQLite page size")
	}
	version := binary.BigEndian.Uint32(header[60:64])
	if version != 0 && version != currentJournalVersion {
		return false, errJournalFormat
	}
	return version == 0, nil
}

func inspectJournalFormat(path string, sidecars []string) error {
	if len(sidecars) != 0 {
		return inspectJournalCopy(path, sidecars)
	}
	needsSchemaCopy, err := inspectJournalHeader(path)
	if err != nil {
		return err
	}
	if needsSchemaCopy {
		return inspectJournalCopy(path, nil)
	}
	return nil
}

func journalRecoverySidecars(path string) ([]string, error) {
	var sidecars []string
	for _, suffix := range []string{"-wal", "-journal"} {
		_, err := os.Lstat(path + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, errors.New("cannot inspect agent journal recovery sidecars")
		}
		sidecars = append(sidecars, suffix)
	}
	return sidecars, nil
}

// Inspect a bounded private main+sidecar snapshot, never the original SHM.
// The writable copy permits SQLite to recover hot rollback journals as well as
// read WAL frames. Only the repeat under the original flock authorizes startup.
func inspectJournalCopy(path string, sidecars []string) (err error) {
	sources := make([]journalInspectionSource, 0, len(sidecars)+1)
	defer func() {
		for _, source := range sources {
			if closeErr := source.file.Close(); closeErr != nil {
				err = errors.Join(err, errors.New("cannot close journal inspection source"))
			}
		}
	}()
	var total int64
	for index := range len(sidecars) + 1 {
		suffix := ""
		if index != 0 {
			suffix = sidecars[index-1]
		}
		file, openErr := privateFile(path + suffix)
		if openErr != nil {
			return errors.New("cannot open journal inspection source")
		}
		info, statErr := file.Stat()
		if statErr != nil {
			file.Close()
			return errors.New("cannot size journal inspection source")
		}
		sources = append(sources, journalInspectionSource{file: file, info: info, suffix: suffix})
		if info.Size() < 0 || info.Size() > maxJournalInspectionBytes-total {
			return errors.New("journal inspection copy exceeds 1 GiB limit; original state retained")
		}
		total += info.Size()
	}
	tempRoot, err := filepath.Abs(os.TempDir())
	if err != nil {
		return errors.New("cannot locate journal inspection temporary directory")
	}
	tempRoot, err = filepath.EvalSymlinks(tempRoot)
	if err != nil {
		return errors.New("cannot locate journal inspection temporary directory")
	}
	stateRoot, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return errors.New("cannot identify original journal state directory")
	}
	relative, err := filepath.Rel(stateRoot, tempRoot)
	if err != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("journal inspection temporary directory must be outside node state")
	}
	var space unix.Statfs_t
	if unix.Statfs(tempRoot, &space) != nil || space.Bsize <= 0 {
		return errors.New("cannot determine temporary space for journal inspection")
	}
	needed := uint64(total + journalInspectionHeadroom)
	blockSize := uint64(space.Bsize)
	blocks := needed / blockSize
	if needed%blockSize != 0 {
		blocks++
	}
	if space.Bavail < blocks {
		return errors.New("insufficient temporary space for journal inspection; original state retained")
	}
	temporary, err := os.MkdirTemp(tempRoot, "cellglen-journal-inspect-")
	if err != nil {
		return errors.New("cannot create private journal inspection copy")
	}
	defer func() {
		if cleanup := os.RemoveAll(temporary); cleanup != nil {
			err = errors.Join(err, errors.New("cannot remove private journal inspection copy"))
		}
	}()
	for _, source := range sources {
		destination, createErr := os.OpenFile(filepath.Join(temporary, "agent.sqlite"+source.suffix), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return errors.New("cannot create journal inspection copy")
		}
		_, copyErr := io.CopyN(destination, source.file, source.info.Size())
		copyErr = errors.Join(copyErr, destination.Close())
		if copyErr != nil {
			return errors.New("cannot copy journal for inspection; original state retained")
		}
		after, statErr := source.file.Stat()
		named, nameErr := os.Lstat(source.file.Name())
		if statErr != nil || nameErr != nil || !os.SameFile(source.info, named) ||
			after.Size() != source.info.Size() || !after.ModTime().Equal(source.info.ModTime()) {
			return errors.New("journal inspection source changed while copying; original state retained")
		}
	}
	uri := url.URL{Scheme: "file", Path: filepath.Join(temporary, "agent.sqlite")}
	db, err := sql.Open("sqlite3", uri.String()+"?mode=rw&_busy_timeout=10000")
	if err != nil {
		return errors.New("cannot open journal inspection copy")
	}
	db.SetMaxOpenConns(1)
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			err = errors.Join(err, errors.New("cannot close journal inspection copy"))
		}
	}()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return errors.New("cannot inspect recovered journal version")
	}
	if version != 0 && version != currentJournalVersion {
		return errJournalFormat
	}
	if version == 0 {
		var objects int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&objects); err != nil {
			return errors.New("cannot inspect recovered journal schema")
		}
		if objects != 0 {
			return errJournalFormat
		}
	}
	return nil
}
