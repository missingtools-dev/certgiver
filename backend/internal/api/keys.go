package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"certgiver/internal/config"
	"certgiver/internal/pki"
	"certgiver/internal/store"
)

// KeySpec describes where a private key comes from.
type KeySpec struct {
	Source     string `json:"source"` // generate | existing | paste | csr
	KeyType    string `json:"keyType"`
	KeyID      string `json:"keyId"`
	PEM        string `json:"pem"`
	Passphrase string `json:"passphrase"`
	CSR        string `json:"csr"`
	Name       string `json:"name"`
}

// resolvedKey is the outcome of resolving a KeySpec (done outside the store lock; it may call
// openssl and KMS).
type resolvedKey struct {
	pub       *pki.PubInfo
	keySource string     // generated | existing | provided | csr  (as recorded on certificates)
	newRec    *store.Key // record to create (generated / newly pasted)
	sealed    []byte     // sealed material for newRec
	existing  string     // id of an existing stored key to use
	plainPEM  []byte     // unencrypted key, when available in this request (generated/pasted)
	generated bool       // plainPEM may be returned to the caller
}

type keyPurpose int

const (
	forLeaf keyPurpose = iota
	forCA
	standalone
)

func (s *Server) resolveKey(ctx context.Context, spec KeySpec, purpose keyPurpose, defaultName, username string) (*resolvedKey, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = defaultName
	}
	if len(name) > 128 {
		return nil, badRequest("key name too long")
	}
	switch spec.Source {
	case "generate":
		if err := pki.AcceptableKey(spec.KeyType); err != nil {
			return nil, badRequest("%v", err)
		}
		pemKey, err := s.ssl.GenerateKey(ctx, spec.KeyType)
		if err != nil {
			return nil, err
		}
		return s.newKeyRecord(ctx, pemKey, name, "generated", username)

	case "paste":
		norm, err := s.ssl.NormalizeKey(ctx, []byte(strings.TrimSpace(spec.PEM)+"\n"), spec.Passphrase)
		if err != nil {
			return nil, badRequest("%v", err)
		}
		rk, err := s.newKeyRecord(ctx, norm, name, "provided", username)
		if err != nil {
			return nil, err
		}
		if err := pki.AcceptableKey(rk.pub.KeyType); err != nil {
			return nil, badRequest("%v", err)
		}
		// The same key may already be stored: reuse that record instead of duplicating it.
		s.st.Lock()
		ex := s.st.KeyByFingerprint(rk.pub.Fingerprint)
		var exCopy store.Key
		if ex != nil {
			exCopy = *ex
		}
		s.st.Unlock()
		if ex != nil {
			switch {
			case purpose == standalone:
				return nil, conflict("this key is already stored as %q", exCopy.Name)
			case purpose == forCA && len(exCopy.Usage) > 0:
				return nil, conflict("this key is already stored as %q and in use; a CA needs its own key", exCopy.Name)
			case purpose == forLeaf && exCopy.UsedByCA():
				return nil, conflict("this key belongs to a CA and cannot be used for a certificate")
			}
			return &resolvedKey{pub: rk.pub, keySource: "existing", existing: exCopy.ID}, nil
		}
		return rk, nil

	case "existing":
		if purpose != forLeaf {
			return nil, badRequest("existing keys can only be used for certificates")
		}
		s.st.Lock()
		k := s.st.Key(spec.KeyID)
		var kc store.Key
		if k != nil {
			kc = *k
		}
		s.st.Unlock()
		if k == nil {
			return nil, notFound("key")
		}
		if kc.UsedByCA() {
			return nil, badRequest("this key belongs to a CA and cannot be used for a certificate")
		}
		pub, err := pki.PubInfoFromPEM([]byte(kc.PublicKeyPEM))
		if err != nil {
			return nil, err
		}
		if err := pki.AcceptableKey(pub.KeyType); err != nil {
			return nil, badRequest("stored key %q cannot be used for new certificates: %v", kc.Name, err)
		}
		return &resolvedKey{pub: pub, keySource: "existing", existing: kc.ID}, nil

	case "csr":
		if purpose != forLeaf {
			return nil, badRequest("a CSR can only be used for certificates")
		}
		pubPEM, err := s.ssl.CSRPublicKey(ctx, []byte(strings.TrimSpace(spec.CSR)+"\n"))
		if err != nil {
			return nil, badRequest("%v", err)
		}
		pub, err := pki.PubInfoFromPEM(pubPEM)
		if err != nil {
			return nil, badRequest("CSR public key: %v", err)
		}
		if err := pki.AcceptableKey(pub.KeyType); err != nil {
			return nil, badRequest("%v", err)
		}
		// If the CSR's key happens to be stored here, link it.
		s.st.Lock()
		ex := s.st.KeyByFingerprint(pub.Fingerprint)
		var exID string
		var exCA bool
		if ex != nil {
			exID, exCA = ex.ID, ex.UsedByCA()
		}
		s.st.Unlock()
		if exCA {
			return nil, badRequest("the CSR's key belongs to a CA and cannot be used for a certificate")
		}
		return &resolvedKey{pub: pub, keySource: "csr", existing: exID}, nil
	}
	return nil, badRequest("invalid key source %q", spec.Source)
}

func (s *Server) newKeyRecord(ctx context.Context, plainPEM []byte, name, source, username string) (*resolvedKey, error) {
	pubPEM, err := s.ssl.PublicKey(ctx, plainPEM)
	if err != nil {
		return nil, err
	}
	pub, err := pki.PubInfoFromPEM(pubPEM)
	if err != nil {
		return nil, err
	}
	sealed, err := s.seal.Seal(plainPEM)
	if err != nil {
		return nil, err
	}
	rec := &store.Key{ID: store.NewID(), Name: name, KeyType: pub.KeyType, Source: source,
		CreatedAt: time.Now().UTC(), CreatedBy: username, Usage: []store.KeyUsage{}, Encryption: s.seal.Mode(),
		PublicKeyPEM: string(pub.PEM), Fingerprint: pub.Fingerprint}
	ks := "provided"
	if source == "generated" {
		ks = "generated"
	}
	return &resolvedKey{pub: pub, keySource: ks, newRec: rec, sealed: sealed, plainPEM: plainPEM, generated: source == "generated"}, nil
}

// commitKey stores a new key record if needed and returns the key id ("" for an unlinked CSR).
// Caller holds the store lock.
func (s *Server) commitKey(rk *resolvedKey) (string, error) {
	if rk.newRec != nil {
		if ex := s.st.KeyByFingerprint(rk.newRec.Fingerprint); ex != nil {
			return "", conflict("this key was stored concurrently; please retry")
		}
		if err := s.st.CreateKey(rk.newRec, rk.sealed); err != nil {
			return "", err
		}
		return rk.newRec.ID, nil
	}
	return rk.existing, nil
}

// addUsage records that a key was used. Caller holds the store lock.
func (s *Server) addUsage(keyID string, u store.KeyUsage) error {
	if keyID == "" {
		return nil
	}
	k := s.st.Key(keyID)
	if k == nil {
		return notFound("key")
	}
	nk := *k
	nk.Usage = append(append([]store.KeyUsage{}, k.Usage...), u)
	return s.st.SaveKey(&nk)
}

// privateKey loads and decrypts a stored key. Caller holds the store lock.
func (s *Server) privateKey(keyID string) ([]byte, error) {
	k := s.st.Key(keyID)
	if k == nil {
		return nil, notFound("key")
	}
	raw, err := s.st.KeyMaterial(k)
	if err != nil {
		return nil, err
	}
	return s.seal.Open(raw)
}

// ---- views & handlers ----

type keyView struct {
	*store.Key
	Encryption any  `json:"encryption,omitempty"` // hide
	Deletable  bool `json:"deletable"`
	UsedByCA   bool `json:"usedByCA"`
	WeakKey    bool `json:"weakKey"` // insecure algorithm: kept, but frozen for new use
}

func viewKey(k *store.Key) keyView {
	return keyView{Key: k, Deletable: len(k.Usage) == 0, UsedByCA: k.UsedByCA(), WeakKey: pki.IsWeakKeyType(k.KeyType)}
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	out := []keyView{}
	for _, k := range s.st.Keys() {
		out = append(out, viewKey(k))
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	var spec KeySpec
	if err := decode(r, &spec); err != nil {
		s.fail(w, err)
		return
	}
	if spec.Source != "generate" && spec.Source != "paste" {
		s.fail(w, badRequest("source must be generate or paste"))
		return
	}
	u := currentUser(r)
	def := spec.KeyType + " key " + time.Now().UTC().Format("2006-01-02 15:04")
	if spec.Source == "paste" {
		def = "Provided key " + time.Now().UTC().Format("2006-01-02 15:04")
	}
	rk, err := s.resolveKey(r.Context(), spec, standalone, def, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	if _, err := s.commitKey(rk); err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("key created", "id", rk.newRec.ID, "type", rk.newRec.KeyType, "source", rk.newRec.Source, "by", u.Username)
	resp := map[string]any{"key": viewKey(rk.newRec)}
	if rk.generated {
		resp["privateKeyPem"] = string(rk.plainPEM)
	}
	writeJSON(w, 201, resp)
}

func (s *Server) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	k := s.st.Key(r.PathValue("id"))
	if k == nil {
		s.fail(w, notFound("key"))
		return
	}
	if len(k.Usage) > 0 {
		s.fail(w, conflict("key has been used and cannot be deleted"))
		return
	}
	if err := s.st.DeleteKey(k.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("key deleted", "id", k.ID, "name", k.Name, "by", currentUser(r).Username)
	writeJSON(w, 200, struct{}{})
}

func (s *Server) handleDownloadKey(w http.ResponseWriter, r *http.Request) {
	if s.cfg.PrivateKeyDownloads != config.DownloadsAdminOnly {
		s.fail(w, forbidden("private key downloads are disabled (PRIVATE_KEY_DOWNLOADS=DISABLED)"))
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	k := s.st.Key(r.PathValue("id"))
	if k == nil {
		s.fail(w, notFound("key"))
		return
	}
	pemKey, err := s.privateKey(k.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Warn("private key downloaded", "id", k.ID, "name", k.Name, "by", currentUser(r).Username)
	sendFile(w, k.Name+".key", "application/x-pem-file", pemKey)
}
