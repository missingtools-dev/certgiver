package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"strings"
	"time"

	"certgiver/internal/pki"
	"certgiver/internal/store"
)

const (
	maxCADays   = 7300
	maxCertDays = 3650
	crlDays     = 30
)

type caView struct {
	*store.CA
	ParentID   *string `json:"parentId"`
	Name       string  `json:"name"`
	CertCount  int     `json:"certCount"`
	ChildCount int     `json:"childCount"`
	CRLURL     string  `json:"crlUrl,omitempty"`
	CRLNumber  any     `json:"crlNumber,omitempty"`
	WeakKey    bool    `json:"weakKey"` // insecure algorithm: can revoke and publish CRLs, but not issue
}

// viewCA builds the API view. Caller holds the store lock.
func (s *Server) viewCA(c *store.CA) caView {
	v := caView{CA: c, Name: c.Subject.CommonName, CertCount: len(s.st.Certs(c.ID)), ChildCount: len(s.st.Children(c.ID)),
		CRLURL: s.crlURL(c.ID), WeakKey: pki.IsWeakKeyType(c.KeyType)}
	if c.ParentID != "" {
		p := c.ParentID
		v.ParentID = &p
	}
	return v
}

func (s *Server) crlURL(caID string) string {
	if s.cfg.CRLBaseURL == "" {
		return ""
	}
	return s.cfg.CRLBaseURL + "/crl/" + caID + ".crl"
}

func (s *Server) handleListCAs(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	out := []caView{}
	for _, c := range s.st.CAs() {
		out = append(out, s.viewCA(c))
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleGetCA(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	c := s.st.CA(r.PathValue("id"))
	if c == nil {
		s.fail(w, notFound("CA"))
		return
	}
	writeJSON(w, 200, s.viewCA(c))
}

// ---- create ----

type createCAReq struct {
	ParentID *string     `json:"parentId"`
	Subject  pki.Subject `json:"subject"`
	Days     int         `json:"days"`
	PathLen  *int        `json:"pathLen"`
	Key      KeySpec     `json:"key"`
}

func (s *Server) handleCreateCA(w http.ResponseWriter, r *http.Request) {
	var req createCAReq
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.createCA(r.Context(), req, currentUser(r).Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 201, res)
}

func (s *Server) createCA(ctx context.Context, req createCAReq, username string) (map[string]any, error) {
	req.Subject.Trim()
	if err := req.Subject.Validate(); err != nil {
		return nil, badRequest("%v", err)
	}
	if req.Days < 1 || req.Days > maxCADays {
		return nil, badRequest("CA validity must be between 1 and %d days", maxCADays)
	}
	if req.PathLen != nil && (*req.PathLen < 0 || *req.PathLen > 10) {
		return nil, badRequest("path length must be between 0 and 10")
	}
	if req.Key.Source != "generate" && req.Key.Source != "paste" {
		return nil, badRequest("CA key source must be generate or paste")
	}
	parentID := ""
	if req.ParentID != nil {
		parentID = *req.ParentID
	}
	rk, err := s.resolveKey(ctx, req.Key, forCA, "CA: "+req.Subject.CommonName, username)
	if err != nil {
		return nil, err
	}

	s.st.Lock()
	defer s.st.Unlock()

	now := time.Now().UTC()
	var parent *store.CA
	sign := pki.SignRequest{SubjectArg: req.Subject.Arg(), Days: req.Days, PublicKeyPEM: rk.pub.PEM}
	var parentChain []byte
	if parentID != "" {
		parent = s.st.CA(parentID)
		if parent == nil {
			return nil, notFound("parent CA")
		}
		if now.After(parent.NotAfter) {
			return nil, badRequest("parent CA has expired")
		}
		if pki.IsWeakKeyType(parent.KeyType) {
			return nil, badRequest("parent CA uses a %s key, which is no longer considered secure; it can no longer sign new certificates", parent.KeyType)
		}
		if err := pki.SameFamily(parent.KeyType, rk.pub.KeyType); err != nil {
			return nil, badRequest("%v", err)
		}
		if parent.PathLen != nil {
			if *parent.PathLen == 0 {
				return nil, badRequest("parent CA has path length 0 and cannot sign sub-CAs")
			}
			max := *parent.PathLen - 1
			if req.PathLen == nil {
				req.PathLen = &max
			} else if *req.PathLen > max {
				return nil, badRequest("path length must be at most %d under this parent", max)
			}
		}
		if limit := maxDays(now, parent.NotAfter); req.Days > limit {
			return nil, badRequest("validity cannot exceed the parent CA's expiry (max %d days)", limit)
		}
		pc, err := s.st.CAFile(parent.ID, "ca.crt")
		if err != nil {
			return nil, err
		}
		if parentChain, err = s.st.CAFile(parent.ID, "chain.pem"); err != nil {
			return nil, err
		}
		pk, err := s.privateKey(parent.KeyID)
		if err != nil {
			return nil, err
		}
		sign.IssuerCert, sign.IssuerKey, sign.Digest = pc, pk, pki.DigestFor(parent.KeyType)
		sign.ExtConfig = pki.CAExtConfig(false, req.PathLen, s.crlURL(parent.ID))
	} else {
		// Self-signed: we need the private key itself.
		var pk []byte
		if rk.plainPEM != nil {
			pk = rk.plainPEM
		} else {
			if pk, err = s.privateKey(rk.existing); err != nil {
				return nil, err
			}
		}
		sign.IssuerKey, sign.Digest = pk, pki.DigestFor(rk.pub.KeyType)
		sign.ExtConfig = pki.CAExtConfig(true, req.PathLen, "")
	}
	if sign.SerialHex, err = pki.NewSerial(); err != nil {
		return nil, err
	}
	certPEM, err := s.ssl.Sign(ctx, sign)
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	keyID, err := s.commitKey(rk)
	if err != nil {
		return nil, err
	}
	ca := &store.CA{ID: store.NewID(), ParentID: parentID, KeyID: keyID, KeyType: rk.pub.KeyType, Origin: "created",
		IsRoot: parent == nil, Subject: req.Subject, SubjectDN: cert.Subject.String(), IssuerDN: cert.Issuer.String(),
		Serial: pki.SerialHex(cert), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, PathLen: req.PathLen,
		Fingerprint: pki.Fingerprint(cert), CreatedAt: now, CreatedBy: username}
	chain := append(append([]byte{}, certPEM...), parentChain...)
	if err := s.st.CreateCA(ca, certPEM, chain); err != nil {
		return nil, err
	}
	if err := s.addUsage(keyID, store.KeyUsage{Kind: "ca", CAID: ca.ID, Label: req.Subject.CommonName, At: now}); err != nil {
		return nil, err
	}
	if err := s.regenCRL(ctx, ca); err != nil {
		s.log.Error("initial CRL generation failed", "ca", ca.ID, "err", err)
	}
	s.log.Info("CA created", "id", ca.ID, "cn", req.Subject.CommonName, "parent", parentID, "by", username)
	// chainPem is the issuer chain only (empty for a root), consistent with issued certificates.
	resp := map[string]any{"ca": s.viewCA(ca), "certificatePem": string(certPEM), "chainPem": string(parentChain)}
	if rk.generated {
		resp["privateKeyPem"] = string(rk.plainPEM)
	}
	return resp, nil
}

func maxDays(now, limit time.Time) int {
	d := int(limit.Sub(now).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}

// ---- import ----

type importCAReq struct {
	CertificatePEM string  `json:"certificatePem"`
	ChainPEM       string  `json:"chainPem"`
	ParentID       *string `json:"parentId"`
	Key            struct {
		PEM        string `json:"pem"`
		Passphrase string `json:"passphrase"`
	} `json:"key"`
}

func (s *Server) handleImportCA(w http.ResponseWriter, r *http.Request) {
	var req importCAReq
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	u := currentUser(r)
	ctx := r.Context()
	certs, err := pki.ParseCertsPEM([]byte(req.CertificatePEM))
	if err != nil || len(certs) == 0 {
		s.fail(w, badRequest("could not parse CA certificate PEM"))
		return
	}
	cert := certs[0]
	if !cert.BasicConstraintsValid || !cert.IsCA {
		s.fail(w, badRequest("certificate is not a CA certificate (basicConstraints CA:TRUE missing)"))
		return
	}
	now := time.Now()
	if now.After(cert.NotAfter) {
		s.fail(w, badRequest("CA certificate has expired"))
		return
	}
	extChain, err := pki.ParseCertsPEM([]byte(req.ChainPEM))
	if err != nil {
		s.fail(w, badRequest("could not parse chain PEM: %v", err))
		return
	}
	extChain = append(certs[1:], extChain...) // allow chain pasted after the certificate
	subj := pki.SubjectFromName(cert.Subject)
	rk, err := s.resolveKey(ctx, KeySpec{Source: "paste", PEM: req.Key.PEM, Passphrase: req.Key.Passphrase},
		forCA, "CA: "+subj.CommonName, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	certPub, err := pki.PubInfoFromCert(cert)
	if err != nil || certPub.Fingerprint != rk.pub.Fingerprint {
		s.fail(w, badRequest("the private key does not match the CA certificate"))
		return
	}
	selfSigned := bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil

	s.st.Lock()
	defer s.st.Unlock()
	fp := pki.Fingerprint(cert)
	for _, c := range s.st.CAs() {
		if c.Fingerprint == fp {
			s.fail(w, conflict("this CA certificate is already present (%s)", c.Subject.CommonName))
			return
		}
	}
	parentID := ""
	var chain []byte
	certPEM := pki.CertToPEM(cert)
	switch {
	case selfSigned:
		if req.ParentID != nil && *req.ParentID != "" {
			s.fail(w, badRequest("a self-signed CA cannot have a parent"))
			return
		}
		chain = certPEM
	default:
		var parent *store.CA
		if req.ParentID != nil && *req.ParentID != "" {
			if parent = s.st.CA(*req.ParentID); parent == nil {
				s.fail(w, notFound("parent CA"))
				return
			}
			if !s.signedBy(cert, parent.ID) {
				s.fail(w, badRequest("the certificate was not signed by the selected parent CA"))
				return
			}
		} else {
			for _, c := range s.st.CAs() {
				if s.signedBy(cert, c.ID) {
					parent = c
					break
				}
			}
		}
		if parent != nil {
			if err := pki.SameFamily(parent.KeyType, rk.pub.KeyType); err != nil {
				s.fail(w, badRequest("%v", err))
				return
			}
			parentID = parent.ID
			pc, err := s.st.CAFile(parent.ID, "chain.pem")
			if err != nil {
				s.fail(w, err)
				return
			}
			chain = append(append([]byte{}, certPEM...), pc...)
		} else {
			if len(extChain) == 0 {
				s.fail(w, badRequest("issuer of this intermediate is not managed here: provide its chain (issuer certificates up to the root)"))
				return
			}
			if cert.CheckSignatureFrom(extChain[0]) != nil {
				s.fail(w, badRequest("the first chain certificate is not the issuer of the CA certificate"))
				return
			}
			if ip, err := pki.PubInfoFromCert(extChain[0]); err == nil {
				if err := pki.SameFamily(ip.KeyType, rk.pub.KeyType); err != nil {
					s.fail(w, badRequest("%v", err))
					return
				}
			}
			chain = append([]byte{}, certPEM...)
			for _, c := range extChain {
				chain = append(chain, pki.CertToPEM(c)...)
			}
		}
	}
	keyID, err := s.commitKey(rk)
	if err != nil {
		s.fail(w, err)
		return
	}
	var pathLen *int
	if cert.MaxPathLen > 0 || (cert.MaxPathLen == 0 && cert.MaxPathLenZero) {
		pl := cert.MaxPathLen
		pathLen = &pl
	}
	ca := &store.CA{ID: store.NewID(), ParentID: parentID, KeyID: keyID, KeyType: rk.pub.KeyType, Origin: "imported",
		IsRoot: selfSigned, Subject: subj, SubjectDN: cert.Subject.String(), IssuerDN: cert.Issuer.String(),
		Serial: pki.SerialHex(cert), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, PathLen: pathLen,
		Fingerprint: fp, CreatedAt: time.Now().UTC(), CreatedBy: u.Username}
	if err := s.st.CreateCA(ca, certPEM, chain); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.addUsage(keyID, store.KeyUsage{Kind: "ca", CAID: ca.ID, Label: subj.CommonName, At: ca.CreatedAt}); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.regenCRL(ctx, ca); err != nil {
		s.log.Error("initial CRL generation failed", "ca", ca.ID, "err", err)
	}
	s.log.Info("CA imported", "id", ca.ID, "cn", subj.CommonName, "by", u.Username)
	writeJSON(w, 201, map[string]any{"ca": s.viewCA(ca)})
}

// signedBy reports whether cert was issued by the stored CA. Caller holds the lock.
func (s *Server) signedBy(cert *x509.Certificate, caID string) bool {
	p, err := s.st.CAFile(caID, "ca.crt")
	if err != nil {
		return false
	}
	pc, err := pki.ParseCertPEM(p)
	if err != nil {
		return false
	}
	return bytes.Equal(cert.RawIssuer, pc.RawSubject) && cert.CheckSignatureFrom(pc) == nil
}

// ---- delete ----

func (s *Server) handleDeleteCA(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	root := s.st.CA(r.PathValue("id"))
	if root == nil {
		s.fail(w, notFound("CA"))
		return
	}
	// Collect the subtree, deepest first.
	var order []*store.CA
	var walk func(c *store.CA)
	walk = func(c *store.CA) {
		for _, ch := range s.st.Children(c.ID) {
			walk(ch)
		}
		order = append(order, c)
	}
	walk(root)
	deleted := map[string]bool{}
	nCerts := 0
	for _, c := range order {
		nCerts += len(s.st.Certs(c.ID))
		deleted[c.ID] = true
	}
	// Drop key usage entries referring to the deleted CAs/certs (keys themselves are kept).
	for _, k := range s.st.Keys() {
		var keep []store.KeyUsage
		for _, u := range k.Usage {
			if !deleted[u.CAID] {
				keep = append(keep, u)
			}
		}
		if len(keep) != len(k.Usage) {
			nk := *k
			nk.Usage = append([]store.KeyUsage{}, keep...)
			if err := s.st.SaveKey(&nk); err != nil {
				s.fail(w, err)
				return
			}
		}
	}
	for _, c := range order {
		if err := s.st.DeleteCA(c.ID); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.log.Warn("CA deleted", "id", root.ID, "cn", root.Subject.CommonName, "subCAs", len(order)-1, "certs", nCerts, "by", currentUser(r).Username)
	writeJSON(w, 200, map[string]int{"deletedCas": len(order), "deletedCerts": nCerts})
}

// ---- downloads ----

func (s *Server) handleDownloadCA(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	c := s.st.CA(r.PathValue("id"))
	if c == nil {
		s.fail(w, notFound("CA"))
		return
	}
	base := safeFilename(c.Subject.CommonName)
	var src, name, ctype string
	der := false
	switch r.PathValue("file") {
	case "cert.pem":
		src, name, ctype = "ca.crt", base+".crt", "application/x-pem-file"
	case "cert.der":
		src, name, ctype, der = "ca.crt", base+".der", "application/pkix-cert", true
	case "chain.pem":
		src, name, ctype = "chain.pem", base+"-chain.pem", "application/x-pem-file"
	case "crl.pem":
		src, name, ctype = "crl.pem", base+".crl.pem", "application/x-pem-file"
	case "crl.der":
		src, name, ctype, der = "crl.pem", base+".crl", "application/pkix-crl", true
	default:
		s.fail(w, notFound("file"))
		return
	}
	data, err := s.st.CAFile(c.ID, src)
	if err != nil {
		s.fail(w, err)
		return
	}
	if der {
		if data, err = pki.CertDER(data); err != nil {
			s.fail(w, err)
			return
		}
	}
	sendFile(w, name, ctype, data)
}

func (s *Server) handlePublicCRL(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutSuffix(r.PathValue("file"), ".crl")
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	if s.st.CA(id) == nil {
		http.NotFound(w, r)
		return
	}
	data, err := s.st.CAFile(id, "crl.pem")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	der, err := pki.CertDER(data)
	if err != nil {
		http.Error(w, "bad CRL", 500)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(der)
}

// ---- CRL ----

// regenCRL rebuilds a CA's CRL. Caller holds the lock.
func (s *Server) regenCRL(ctx context.Context, ca *store.CA) error {
	key, err := s.privateKey(ca.KeyID)
	if err != nil {
		return err
	}
	caPEM, err := s.st.CAFile(ca.ID, "ca.crt")
	if err != nil {
		return err
	}
	var entries []pki.RevokedEntry
	for _, c := range s.st.Certs(ca.ID) {
		if c.Revoked && c.RevokedAt != nil {
			entries = append(entries, pki.RevokedEntry{SerialHex: c.Serial, NotAfter: c.NotAfter, RevokedAt: *c.RevokedAt, Reason: c.RevocationReason})
		}
	}
	nc := *ca
	nc.CRLNumber++
	crl, err := s.ssl.GenCRL(ctx, caPEM, key, pki.DigestFor(ca.KeyType), nc.CRLNumber, crlDays, entries)
	if err != nil {
		return err
	}
	if err := s.st.WriteCAFile(ca.ID, "crl.pem", crl); err != nil {
		return err
	}
	nc.CRLNext = time.Now().UTC().Add(crlDays * 24 * time.Hour)
	return s.st.SaveCA(&nc)
}

// RefreshCRLs regenerates CRLs that are due within 10 days. Called periodically.
func (s *Server) RefreshCRLs(ctx context.Context) {
	s.st.Lock()
	defer s.st.Unlock()
	now := time.Now()
	for _, c := range s.st.CAs() {
		if now.After(c.NotAfter) || c.CRLNext.Sub(now) > 10*24*time.Hour {
			continue
		}
		if err := s.regenCRL(ctx, c); err != nil {
			s.log.Error("CRL refresh failed", "ca", c.ID, "err", err)
		} else {
			s.log.Info("CRL refreshed", "ca", c.ID, "cn", c.Subject.CommonName)
		}
	}
}
