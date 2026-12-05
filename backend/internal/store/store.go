// Package store persists all state as JSON/PEM files in a directory tree. The full metadata set is
// held in memory and written through to disk; the process is the single owner of the data dir.
//
//	<data>/system.json
//	<data>/tls/server.{crt,key}
//	<data>/users/<id>.json
//	<data>/keys/<id>/key.json, key.pem | key.pem.enc
//	<data>/cas/<id>/ca.json, ca.crt, chain.pem, crl.pem
//	<data>/cas/<id>/certs/<serial>/cert.json, cert.pem
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"certgiver/internal/pki"
)

var ErrNotFound = errors.New("not found")

// SelfSignedID is the pseudo CA id under which self-signed certificates are kept
// (stored in <data>/selfsigned/<serial>/).
const SelfSignedID = "self-signed"

type System struct {
	CreatedAt      time.Time `json:"createdAt"`
	Salt           []byte    `json:"salt"`
	EncryptionMode string    `json:"encryptionMode"`
	Verifier       []byte    `json:"verifier,omitempty"` // sealed known plaintext, proves secret is right
}

type User struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	Role               string    `json:"role"`
	PasswordHash       string    `json:"passwordHash"`
	Disabled           bool      `json:"disabled"`
	MustChangePassword bool      `json:"mustChangePassword"`
	IsRecovery         bool      `json:"isRecovery"`
	CreatedAt          time.Time `json:"createdAt"`
}

type KeyUsage struct {
	Kind   string    `json:"kind"` // ca | cert
	CAID   string    `json:"caId"`
	Serial string    `json:"serial,omitempty"`
	Label  string    `json:"label"`
	At     time.Time `json:"at"`
}

type Key struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	KeyType      string     `json:"keyType"`
	Source       string     `json:"source"` // generated | provided
	CreatedAt    time.Time  `json:"createdAt"`
	CreatedBy    string     `json:"createdBy"`
	Usage        []KeyUsage `json:"usage"`
	Encryption   string     `json:"encryption"`
	PublicKeyPEM string     `json:"publicKeyPem"`
	Fingerprint  string     `json:"fingerprint"`
}

func (k *Key) UsedByCA() bool {
	for _, u := range k.Usage {
		if u.Kind == "ca" {
			return true
		}
	}
	return false
}

type CA struct {
	ID          string      `json:"id"`
	ParentID    string      `json:"parentId,omitempty"`
	KeyID       string      `json:"keyId"`
	KeyType     string      `json:"keyType"`
	Origin      string      `json:"origin"` // created | imported
	IsRoot      bool        `json:"isRoot"`
	Subject     pki.Subject `json:"subject"`
	SubjectDN   string      `json:"subjectDn"`
	IssuerDN    string      `json:"issuerDn"`
	Serial      string      `json:"serial"`
	NotBefore   time.Time   `json:"notBefore"`
	NotAfter    time.Time   `json:"notAfter"`
	PathLen     *int        `json:"pathLen"`
	Fingerprint string      `json:"fingerprint"`
	CreatedAt   time.Time   `json:"createdAt"`
	CreatedBy   string      `json:"createdBy"`
	CRLNumber   int64       `json:"crlNumber"`
	CRLNext     time.Time   `json:"crlNextUpdate"`
}

type Cert struct {
	CAID             string      `json:"caId"`
	Serial           string      `json:"serial"`
	CommonName       string      `json:"commonName"`
	Subject          pki.Subject `json:"subject"`
	SubjectDN        string      `json:"subjectDn"`
	SANs             []pki.SAN   `json:"sans"`
	Profile          string      `json:"profile"`
	KeyID            string      `json:"keyId,omitempty"`
	KeySource        string      `json:"keySource"` // generated | existing | provided | csr
	KeyType          string      `json:"keyType"`
	PublicKeyPEM     string      `json:"publicKeyPem"`
	NotBefore        time.Time   `json:"notBefore"`
	NotAfter         time.Time   `json:"notAfter"`
	Revoked          bool        `json:"revoked"`
	RevokedAt        *time.Time  `json:"revokedAt,omitempty"`
	RevocationReason string      `json:"revocationReason,omitempty"`
	CreatedAt        time.Time   `json:"createdAt"`
	CreatedBy        string      `json:"createdBy"`
	RenewedFrom      string      `json:"renewedFrom,omitempty"`
	RenewedTo        string      `json:"renewedTo,omitempty"`
	Fingerprint      string      `json:"fingerprint"`
}

// Store is safe for concurrent use; callers performing read-modify-write sequences across several
// objects should hold Lock()/Unlock() around them.
type Store struct {
	Dir string
	sync.Mutex

	System *System
	users  map[string]*User
	keys   map[string]*Key
	cas    map[string]*CA
	certs  map[string]map[string]*Cert // caID -> serial -> cert
}

func Open(dir string) (*Store, error) {
	s := &Store{Dir: dir, users: map[string]*User{}, keys: map[string]*Key{}, cas: map[string]*CA{}, certs: map[string]map[string]*Cert{}}
	for _, d := range []string{"", "users", "keys", "cas", "tls", "selfsigned"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	var sys System
	if err := readJSON(filepath.Join(dir, "system.json"), &sys); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		sys = System{CreatedAt: time.Now().UTC(), Salt: randBytes(32)}
		if err := writeJSON(filepath.Join(dir, "system.json"), &sys); err != nil {
			return nil, err
		}
	}
	s.System = &sys
	if err := loadDir(filepath.Join(dir, "users"), func(p string) error {
		if !strings.HasSuffix(p, ".json") {
			return nil
		}
		var u User
		if err := readJSON(p, &u); err != nil {
			return err
		}
		s.users[u.ID] = &u
		return nil
	}); err != nil {
		return nil, err
	}
	if err := loadDir(filepath.Join(dir, "keys"), func(p string) error {
		var k Key
		if err := readJSON(filepath.Join(p, "key.json"), &k); err != nil {
			return err
		}
		s.keys[k.ID] = &k
		return nil
	}); err != nil {
		return nil, err
	}
	s.certs[SelfSignedID] = map[string]*Cert{}
	if err := loadDir(filepath.Join(dir, "selfsigned"), func(p string) error {
		var ce Cert
		if err := readJSON(filepath.Join(p, "cert.json"), &ce); err != nil {
			return err
		}
		s.certs[SelfSignedID][ce.Serial] = &ce
		return nil
	}); err != nil {
		return nil, err
	}
	if err := loadDir(filepath.Join(dir, "cas"), func(p string) error {
		var c CA
		if err := readJSON(filepath.Join(p, "ca.json"), &c); err != nil {
			return err
		}
		s.cas[c.ID] = &c
		s.certs[c.ID] = map[string]*Cert{}
		return loadDir(filepath.Join(p, "certs"), func(cp string) error {
			var ce Cert
			if err := readJSON(filepath.Join(cp, "cert.json"), &ce); err != nil {
				return err
			}
			s.certs[c.ID][ce.Serial] = &ce
			return nil
		})
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) SaveSystem() error { return writeJSON(filepath.Join(s.Dir, "system.json"), s.System) }

// ---- users ----

func (s *Store) Users() []*User {
	out := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func (s *Store) User(id string) *User { return s.users[id] }

func (s *Store) UserByName(name string) *User {
	for _, u := range s.users {
		if strings.EqualFold(u.Username, name) {
			return u
		}
	}
	return nil
}

func (s *Store) SaveUser(u *User) error {
	if err := writeJSON(filepath.Join(s.Dir, "users", u.ID+".json"), u); err != nil {
		return err
	}
	s.users[u.ID] = u
	return nil
}

func (s *Store) DeleteUser(id string) error {
	if err := os.Remove(filepath.Join(s.Dir, "users", id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.users, id)
	return nil
}

// ---- keys ----

func (s *Store) Keys() []*Key {
	out := make([]*Key, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) Key(id string) *Key { return s.keys[id] }

func (s *Store) KeyByFingerprint(fp string) *Key {
	for _, k := range s.keys {
		if k.Fingerprint == fp {
			return k
		}
	}
	return nil
}

func (s *Store) keyFile(k *Key) string {
	name := "key.pem"
	if k.Encryption != "NONE" {
		name = "key.pem.enc"
	}
	return filepath.Join(s.Dir, "keys", k.ID, name)
}

// CreateKey persists a new key record together with its (already sealed) material.
func (s *Store) CreateKey(k *Key, sealed []byte) error {
	dir := filepath.Join(s.Dir, "keys", k.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(s.keyFile(k), sealed, 0o600); err != nil {
		return err
	}
	return s.SaveKey(k)
}

func (s *Store) SaveKey(k *Key) error {
	if err := writeJSON(filepath.Join(s.Dir, "keys", k.ID, "key.json"), k); err != nil {
		return err
	}
	s.keys[k.ID] = k
	return nil
}

func (s *Store) KeyMaterial(k *Key) ([]byte, error) { return os.ReadFile(s.keyFile(k)) }

func (s *Store) DeleteKey(id string) error {
	if err := os.RemoveAll(filepath.Join(s.Dir, "keys", id)); err != nil {
		return err
	}
	delete(s.keys, id)
	return nil
}

// ---- CAs ----

func (s *Store) CAs() []*CA {
	out := make([]*CA, 0, len(s.cas))
	for _, c := range s.cas {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) CA(id string) *CA { return s.cas[id] }

func (s *Store) Children(id string) []*CA {
	var out []*CA
	for _, c := range s.CAs() {
		if c.ParentID == id {
			out = append(out, c)
		}
	}
	return out
}

func (s *Store) caDir(id string) string { return filepath.Join(s.Dir, "cas", id) }

func (s *Store) CreateCA(c *CA, certPEM, chainPEM []byte) error {
	if err := os.MkdirAll(filepath.Join(s.caDir(c.ID), "certs"), 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.caDir(c.ID), "ca.crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.caDir(c.ID), "chain.pem"), chainPEM, 0o644); err != nil {
		return err
	}
	if _, ok := s.certs[c.ID]; !ok {
		s.certs[c.ID] = map[string]*Cert{}
	}
	return s.SaveCA(c)
}

func (s *Store) SaveCA(c *CA) error {
	if err := writeJSON(filepath.Join(s.caDir(c.ID), "ca.json"), c); err != nil {
		return err
	}
	s.cas[c.ID] = c
	return nil
}

func (s *Store) CAFile(id, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(s.caDir(id), name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Store) WriteCAFile(id, name string, data []byte) error {
	return writeFile(filepath.Join(s.caDir(id), name), data, 0o644)
}

// DeleteCA removes a CA directory (with its certs) and its in-memory records. Not recursive over
// sub-CAs: the caller handles the hierarchy.
func (s *Store) DeleteCA(id string) error {
	if err := os.RemoveAll(s.caDir(id)); err != nil {
		return err
	}
	delete(s.cas, id)
	delete(s.certs, id)
	return nil
}

// ---- certs ----

func (s *Store) Certs(caID string) []*Cert {
	var out []*Cert
	for cid, m := range s.certs {
		if caID != "" && cid != caID {
			continue
		}
		for _, c := range m {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) Cert(caID, serial string) *Cert {
	if m, ok := s.certs[caID]; ok {
		return m[serial]
	}
	return nil
}

func (s *Store) certDir(caID, serial string) string {
	if caID == SelfSignedID {
		return filepath.Join(s.Dir, "selfsigned", serial)
	}
	return filepath.Join(s.caDir(caID), "certs", serial)
}

func (s *Store) CreateCert(c *Cert, certPEM []byte) error {
	if err := os.MkdirAll(s.certDir(c.CAID, c.Serial), 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.certDir(c.CAID, c.Serial), "cert.pem"), certPEM, 0o644); err != nil {
		return err
	}
	return s.SaveCert(c)
}

func (s *Store) SaveCert(c *Cert) error {
	if err := writeJSON(filepath.Join(s.certDir(c.CAID, c.Serial), "cert.json"), c); err != nil {
		return err
	}
	if _, ok := s.certs[c.CAID]; !ok {
		s.certs[c.CAID] = map[string]*Cert{}
	}
	s.certs[c.CAID][c.Serial] = c
	return nil
}

func (s *Store) CertPEM(caID, serial string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(s.certDir(caID, serial), "cert.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// ---- TLS ----

func (s *Store) TLSPaths() (cert, key string) {
	return filepath.Join(s.Dir, "tls", "server.crt"), filepath.Join(s.Dir, "tls", "server.key")
}

// ---- file helpers ----

func NewID() string { return hex.EncodeToString(randBytes(12)) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func loadDir(dir string, fn func(path string) error) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := fn(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("loading %s: %w", filepath.Join(dir, e.Name()), err)
		}
	}
	return nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), 0o600)
}

// writeFile writes atomically: temp file in the same dir, fsync, rename.
func writeFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
