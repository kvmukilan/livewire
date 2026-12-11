// Package runstate stores secret-free, crash-consistent replay progress.
package runstate

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/kvmukilan/livewire/internal/securefile"
)

const Version = 1

type Manifest struct {
	Version             int    `json:"version"`
	CaptureDigest       string `json:"captureDigest"`
	ConfigurationDigest string `json:"configurationDigest"`
}
type Result struct {
	Completed bool `json:"completed"`
	Verified  bool `json:"verified"`
	Matched   bool `json:"matched"`
	Sent      int  `json:"sent"`
	Received  int  `json:"received"`
}
type Event struct {
	Artifact  string    `json:"artifact,omitempty"`
	Session   string    `json:"session"`
	Kind      string    `json:"kind"`
	Operation int       `json:"operation,omitempty"`
	Result    *Result   `json:"result,omitempty"`
	Resource  *Resource `json:"resource,omitempty"`
}

type Resource struct {
	Target     string `json:"target"`
	TargetPort uint16 `json:"targetPort"`
	LocalPort  uint16 `json:"localPort"`
	Owner      string `json:"owner"`
}
type record struct {
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Event    Event  `json:"event"`
	Hash     string `json:"hash"`
}
type Progress struct {
	Started            bool    `json:"started"`
	Uncertain          bool    `json:"uncertain"`
	LastConfirmed      int     `json:"lastConfirmed"`
	UncertainOperation int     `json:"uncertainOperation,omitempty"`
	Result             *Result `json:"result,omitempty"`
}
type Store struct {
	mu        sync.Mutex
	dir       string
	lock      *os.File
	journal   *os.File
	sequence  uint64
	previous  string
	progress  map[string]Progress
	failure   error
	resources map[string]Resource
	artifacts []string
	// created is the identity of the directory Open made, so a run that fails
	// before it journals anything can give the name back for the next
	// attempt. It is nil for resumed state and for anything Open did not make.
	created os.FileInfo
}

func Digest(value any) (string, error) {
	b, e := json.Marshal(value)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// Open reserves a new state directory, or verifies and locks an existing one.
// Preview validates existing state without truncating or creating files.
func Open(dir string, manifest Manifest, resume, preview bool) (store *Store, retErr error) {
	if manifest.Version != Version || manifest.CaptureDigest == "" || manifest.ConfigurationDigest == "" {
		return nil, fmt.Errorf("invalid state manifest")
	}
	if preview && !resume {
		return nil, fmt.Errorf("preview requires an existing run")
	}
	if !resume {
		if err := os.Mkdir(dir, 0700); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir, progress: map[string]Progress{}, resources: map[string]Resource{}}
	defer func() {
		if retErr != nil {
			s.CloseDiscardingUnused()
		}
	}()
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("state path must be a real directory")
	}
	if !resume {
		// On Windows the file identity is loaded lazily from the path on the
		// first comparison; load it now so a later swap of dir is not mistaken
		// for the directory made above.
		os.SameFile(info, info)
		s.created = info
	}
	lockPath := filepath.Join(dir, "run.lock")
	if err := regularOrMissing(lockPath); err != nil {
		return nil, err
	}
	flags := os.O_RDWR | os.O_CREATE
	if preview {
		flags = os.O_RDWR
	}
	s.lock, err = os.OpenFile(lockPath, flags, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(s.lock); err != nil {
		return nil, fmt.Errorf("run is already locked or cannot be locked: %w", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if resume {
		if err := regularOrMissing(manifestPath); err != nil {
			return nil, err
		}
		b, err := readLimited(manifestPath, 1<<20)
		if err != nil {
			return nil, err
		}
		var existing Manifest
		if err := decodeStrict(b, &existing); err != nil {
			return nil, err
		}
		if existing != manifest {
			return nil, fmt.Errorf("resume refused: capture, configuration, or checkpoint version differs")
		}
	} else {
		b, _ := json.Marshal(manifest)
		if err := securefile.WriteFileAtomic(manifestPath, b); err != nil {
			return nil, err
		}
	}
	journalPath := filepath.Join(dir, "journal.jsonl")
	if err := regularOrMissing(journalPath); err != nil {
		return nil, err
	}
	if preview {
		flags = os.O_RDONLY
	} else if resume {
		flags = os.O_RDWR
	} else {
		flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	}
	s.journal, err = os.OpenFile(journalPath, flags, 0600)
	if err != nil {
		return nil, err
	}
	valid, err := s.load()
	if err != nil {
		return nil, err
	}
	if !preview {
		if err = s.journal.Truncate(valid); err != nil {
			return nil, err
		}
		if _, err = s.journal.Seek(valid, io.SeekStart); err != nil {
			return nil, err
		}
	} else {
		s.failure = fmt.Errorf("preview state is read-only")
	}
	return s, nil
}

func regularOrMissing(path string) error {
	i, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !i.Mode().IsRegular() {
		return fmt.Errorf("state file is not regular: %s", filepath.Base(path))
	}
	return nil
}
func readLimited(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("state file exceeds size limit")
	}
	return b, e
}
func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}
func recordHash(r record) string { r.Hash = ""; h, _ := Digest(r); return h }

func (s *Store) load() (int64, error) {
	r := bufio.NewReaderSize(s.journal, 64*1024)
	var offset int64
	for {
		line, e := r.ReadSlice('\n')
		if e == io.EOF {
			return offset, nil
		} // only an unterminated final record may be discarded
		if e != nil {
			return offset, fmt.Errorf("invalid journal record: %w", e)
		}
		var rec record
		if e = decodeStrict(line, &rec); e != nil {
			return offset, fmt.Errorf("corrupt committed journal record: %w", e)
		}
		if rec.Sequence != s.sequence+1 || rec.Previous != s.previous || rec.Hash != recordHash(rec) {
			return offset, fmt.Errorf("journal chain verification failed")
		}
		if e = s.apply(rec.Event); e != nil {
			return offset, e
		}
		s.sequence, s.previous = rec.Sequence, rec.Hash
		offset += int64(len(line))
	}
}
func (s *Store) apply(e Event) error {
	commit, err := s.resolve(e)
	if err != nil {
		return err
	}
	commit()
	return nil
}

// resolve validates an event against the current state without changing it and
// returns the state change to make once the event is durable. Validation has to
// come before the journal write: a record that is written and then refused
// fails chain replay on every later open.
func (s *Store) resolve(e Event) (func(), error) {
	if e.Session == "" || len(e.Session) > 256 || e.Operation < 0 {
		return nil, fmt.Errorf("invalid journal event")
	}
	p := s.progress[e.Session]
	switch e.Kind {
	case "evidence-partial", "evidence-published":
		if e.Artifact == "" {
			return nil, fmt.Errorf("missing evidence reference")
		}
		return func() { s.artifacts = append(s.artifacts, e.Artifact) }, nil
	case "resource-intent":
		if e.Resource == nil {
			return nil, fmt.Errorf("missing resource")
		}
		return func() { s.resources[e.Session] = *e.Resource }, nil
	case "resource-released":
		return func() { delete(s.resources, e.Session) }, nil
	case "begin":
		p.Started = true
		p.Result = nil
	case "intent":
		if !p.Started {
			return nil, fmt.Errorf("intent before session")
		}
		p.Uncertain = true
		p.UncertainOperation = e.Operation
	case "ack":
		if !p.Started {
			return nil, fmt.Errorf("ack before session")
		}
		p.LastConfirmed = e.Operation
	case "finish":
		if !p.Started || e.Result == nil {
			return nil, fmt.Errorf("invalid session completion")
		}
		p.Result = e.Result
		if e.Result.Completed {
			p.Uncertain = false
			p.UncertainOperation = 0
		}
	default:
		return nil, fmt.Errorf("unknown journal event")
	}
	return func() { s.progress[e.Session] = p }, nil
}

func (s *Store) Owner() string {
	path, _ := filepath.Abs(s.dir)
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:16])
}

func (s *Store) EvidenceReference(path string, published bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kind := "evidence-partial"
	if published {
		kind = "evidence-published"
	}
	return s.append(Event{Session: "evidence", Kind: kind, Artifact: path})
}
func (s *Store) ResourceIntent(key string, r Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Event{Session: key, Kind: "resource-intent", Resource: &r})
}
func (s *Store) ResourceReleased(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Event{Session: key, Kind: "resource-released"})
}
func (s *Store) Resources() map[string]Resource {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Resource{}
	for k, v := range s.resources {
		out[k] = v
	}
	return out
}
func (s *Store) append(e Event) error {
	if s.failure != nil {
		return s.failure
	}
	// Nothing has been written yet, so a refused event leaves both the journal
	// and this store usable.
	commit, err := s.resolve(e)
	if err != nil {
		return err
	}
	r := record{Sequence: s.sequence + 1, Previous: s.previous, Event: e}
	r.Hash = recordHash(r)
	b, err := json.Marshal(r)
	if err == nil {
		b = append(b, '\n')
		var n int
		n, err = s.journal.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = s.journal.Sync()
	}
	if err != nil {
		s.failure = fmt.Errorf("persist replay progress: %w", err)
		return s.failure
	}
	commit()
	s.sequence, s.previous = r.Sequence, r.Hash
	return nil
}

func (s *Store) Begin(key string, restartSafe bool) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.progress[key]
	if p.Result != nil && p.Result.Completed {
		copy := *p.Result
		return &copy, nil
	}
	if p.Uncertain && !restartSafe {
		return nil, fmt.Errorf("resume blocked for %s: operation outcome is uncertain (last confirmed %d); target validation is required", key, p.LastConfirmed)
	}
	return nil, s.append(Event{Session: key, Kind: "begin"})
}
func (s *Store) Record(key, kind string, operation int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Event{Session: key, Kind: kind, Operation: operation})
}

func (s *Store) Restart(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Event{Session: key, Kind: "begin"})
}
func (s *Store) Finish(key string, result Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.append(Event{Session: key, Kind: "finish", Result: &result}); e != nil {
		return e
	}
	b, e := json.Marshal(struct {
		Version  int                 `json:"version"`
		Sequence uint64              `json:"sequence"`
		Hash     string              `json:"hash"`
		Progress map[string]Progress `json:"progress"`
		Evidence []string            `json:"evidence"`
	}{Version, s.sequence, s.previous, s.progress, s.artifacts})
	if e != nil {
		return e
	}
	// The journal is authoritative. Checkpoints are immutable accelerators/evidence.
	path := filepath.Join(s.dir, fmt.Sprintf("checkpoint-%020d.json", s.sequence))
	if e = securefile.WriteFileAtomic(path, b); e != nil {
		s.failure = e
	}
	return e
}
func (s *Store) Progress() map[string]Progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Progress{}
	for k, v := range s.progress {
		if v.Result != nil {
			r := *v.Result
			v.Result = &r
		}
		out[k] = v
	}
	return out
}

// stateFiles are the only names Open writes into a new state directory.
var stateFiles = map[string]bool{"journal.jsonl": true, "manifest.json": true, "run.lock": true}

// CloseDiscardingUnused closes the store and, when Open created its directory
// and no event has been journaled since, removes the directory again. A run
// that fails before replay starts then leaves nothing that blocks reusing the
// same -state-dir. Nothing is removed from resumed state, from a path that no
// longer names the directory Open made, or from a directory holding anything
// besides the store's own files; those are only closed.
func (s *Store) CloseDiscardingUnused() error {
	s.mu.Lock()
	created := s.created
	unused := created != nil && s.sequence == 0
	s.created = nil
	s.mu.Unlock()
	if !unused {
		return s.Close()
	}
	root := openCreatedDir(s.dir, created)
	if root == nil {
		return s.Close()
	}
	var errs []error
	if removeBeforeUnlock {
		// Removing while the lock is held keeps a concurrent -resume from
		// opening the run between the check and the removal.
		errs = append(errs, removeStateFiles(root)...)
		errs = append(errs, s.Close())
	} else {
		// Windows cannot remove files that are still open, so close first and
		// check the contents again.
		errs = append(errs, s.Close())
		if onlyStateFiles(root) {
			errs = append(errs, removeStateFiles(root)...)
		} else {
			root.Close()
			return errors.Join(errs...)
		}
	}
	errs = append(errs, root.Close())
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// os.Remove refuses a directory that still holds anything else, and a
	// symlink swapped in since the check above is not a directory we made.
	if info, err := os.Lstat(s.dir); err != nil || !isRealDir(info) || !os.SameFile(info, created) {
		return nil
	}
	if err := os.Remove(s.dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// openCreatedDir opens dir for removal only when it is still the real
// directory Open made and holds nothing but the store's own files. Removal then
// goes through the returned root, so a component swapped later cannot redirect
// it elsewhere.
func openCreatedDir(dir string, created os.FileInfo) *os.Root {
	if info, err := os.Lstat(dir); err != nil || !isRealDir(info) || !os.SameFile(info, created) {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	if info, err := root.Stat("."); err != nil || !os.SameFile(info, created) || !onlyStateFiles(root) {
		root.Close()
		return nil
	}
	return root
}

func isRealDir(info os.FileInfo) bool { return info.IsDir() && info.Mode()&os.ModeSymlink == 0 }

func onlyStateFiles(root *os.Root) bool {
	f, err := root.Open(".")
	if err != nil {
		return false
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !stateFiles[e.Name()] || !e.Type().IsRegular() {
			return false
		}
	}
	return true
}

func removeStateFiles(root *os.Root) []error {
	var errs []error
	for name := range stateFiles {
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errs
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	if s.journal != nil {
		errs = append(errs, s.journal.Close())
		s.journal = nil
	}
	if s.lock != nil {
		errs = append(errs, unlockFile(s.lock), s.lock.Close())
		s.lock = nil
	}
	return errors.Join(errs...)
}
