package api

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"time"

	"certgiver/internal/pki"
	"certgiver/internal/store"
)

type certView struct {
	*store.Cert
	PublicKeyPEM any     `json:"publicKeyPem,omitempty"` // hide
	Revoked      any     `json:"revoked,omitempty"`      // folded into status
	Status       string  `json:"status"`
	KeyIDOut     *string `json:"keyId"`
	SelfSigned   bool    `json:"selfSigned"`
	WeakKey      bool    `json:"weakKey"` // insecure algorithm: renew only with a new key
}

func viewCert(c *store.Cert) certView {
	v := certView{Cert: c, Status: "valid", SelfSigned: c.CAID == store.SelfSignedID,
		WeakKey: pki.IsWeakKeyType(c.KeyType)}
	if c.Revoked {
		v.Status = "revoked"
	} else if time.Now().After(c.NotAfter) {
		v.Status = "expired"
	}
	if c.KeyID != "" {
		id := c.KeyID
		v.KeyIDOut = &id
	}
	return v
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	out := []certView{}
	for _, c := range s.st.Certs(r.URL.Query().Get("caId")) {
		out = append(out, viewCert(c))
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleGetCert(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	c := s.st.Cert(r.PathValue("id"), r.PathValue("serial"))
	if c == nil {
		s.fail(w, notFound("certificate"))
		return
	}
	writeJSON(w, 200, viewCert(c))
}

// ---- issue ----

type issueReq struct {
	Subject         pki.Subject `json:"subject"`
	SANs            []string    `json:"sans"`
	IncludeCNInSANs bool        `json:"includeCnInSans"`
	Profile         string      `json:"profile"`
	Days            int         `json:"days"`
	Key             KeySpec     `json:"key"`
	PKCS12Password  string      `json:"pkcs12Password"`
}

// leafParams is a fully validated issuance request.
type leafParams struct {
	subject     pki.Subject
	sans        []pki.SAN
	profile     string
	days        int
	key         *resolvedKey
	renewedFrom string
	p12Password string
}

func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	var req issueReq
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	req.Subject.Trim()
	if err := req.Subject.Validate(); err != nil {
		s.fail(w, badRequest("%v", err))
		return
	}
	var sans []pki.SAN
	seen := map[pki.SAN]bool{}
	add := func(v string) error {
		san, err := pki.ParseSAN(v)
		if err != nil {
			return err
		}
		if !seen[san] {
			seen[san] = true
			sans = append(sans, san)
		}
		return nil
	}
	if req.IncludeCNInSANs {
		// Only if the CN is a valid hostname / IP; otherwise it is just a label.
		_ = add(req.Subject.CommonName)
	}
	for _, v := range req.SANs {
		if v == "" {
			continue
		}
		if err := add(v); err != nil {
			s.fail(w, badRequest("%v", err))
			return
		}
	}
	if len(sans) > 100 {
		s.fail(w, badRequest("too many SANs (max 100)"))
		return
	}
	if req.Profile == "" {
		req.Profile = "server"
	}
	if req.Profile != "server" && req.Profile != "client" && req.Profile != "server+client" {
		s.fail(w, badRequest("profile must be server, client or server+client"))
		return
	}
	if req.Profile != "client" && len(sans) == 0 {
		s.fail(w, badRequest("a server certificate needs at least one SAN (DNS name or IP)"))
		return
	}
	if req.Days < 1 || req.Days > maxCertDays {
		s.fail(w, badRequest("validity must be between 1 and %d days", maxCertDays))
		return
	}
	u := currentUser(r)
	rk, err := s.resolveKey(r.Context(), req.Key, forLeaf, req.Subject.CommonName, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.issueLeaf(r.Context(), r.PathValue("id"), leafParams{subject: req.Subject, sans: sans, profile: req.Profile,
		days: req.Days, key: rk, p12Password: req.PKCS12Password}, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 201, res)
}

func (s *Server) issueLeaf(ctx context.Context, caID string, p leafParams, username string) (map[string]any, error) {
	s.st.Lock()
	defer s.st.Unlock()
	now := time.Now().UTC()
	// Last line of defence for every issuing path (new, existing key, renewal with the same key).
	if err := pki.AcceptableKey(p.key.pub.KeyType); err != nil {
		if p.renewedFrom != "" {
			return nil, badRequest("%v Renew this certificate with a new key.", err)
		}
		return nil, badRequest("%v", err)
	}
	sign := pki.SignRequest{SubjectArg: p.subject.Arg(), PublicKeyPEM: p.key.pub.PEM, Days: p.days}
	var chain []byte
	var err error
	if caID == store.SelfSignedID {
		// Self-signed: the certificate's own key signs it, so we need the private key.
		switch {
		case p.key.plainPEM != nil:
			sign.IssuerKey = p.key.plainPEM
		case p.key.existing != "" && p.key.keySource != "csr":
			if sign.IssuerKey, err = s.privateKey(p.key.existing); err != nil {
				return nil, err
			}
		default:
			return nil, badRequest("a self-signed certificate needs its private key; CSRs cannot be self-signed here")
		}
		sign.Digest = pki.DigestFor(p.key.pub.KeyType)
		if sign.ExtConfig, err = pki.LeafExtConfig(p.profile, p.sans, p.key.pub.IsRSA, true, ""); err != nil {
			return nil, badRequest("%v", err)
		}
	} else {
		ca := s.st.CA(caID)
		if ca == nil {
			return nil, notFound("CA")
		}
		if now.After(ca.NotAfter) {
			return nil, badRequest("CA has expired")
		}
		if pki.IsWeakKeyType(ca.KeyType) {
			return nil, badRequest("this CA uses a %s key, which is no longer considered secure; it can no longer issue certificates (revocation and CRLs still work)", ca.KeyType)
		}
		if err := pki.SameFamily(ca.KeyType, p.key.pub.KeyType); err != nil {
			return nil, badRequest("%v", err)
		}
		if limit := maxDays(now, ca.NotAfter); p.days > limit {
			return nil, badRequest("validity cannot exceed the CA's expiry (max %d days)", limit)
		}
		if sign.IssuerCert, err = s.st.CAFile(ca.ID, "ca.crt"); err != nil {
			return nil, err
		}
		if chain, err = s.st.CAFile(ca.ID, "chain.pem"); err != nil {
			return nil, err
		}
		if sign.IssuerKey, err = s.privateKey(ca.KeyID); err != nil {
			return nil, err
		}
		sign.Digest = pki.DigestFor(ca.KeyType)
		if sign.ExtConfig, err = pki.LeafExtConfig(p.profile, p.sans, p.key.pub.IsRSA, false, s.crlURL(ca.ID)); err != nil {
			return nil, badRequest("%v", err)
		}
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
	keyID, err := s.commitKey(p.key)
	if err != nil {
		return nil, err
	}
	rec := &store.Cert{CAID: caID, Serial: pki.SerialHex(cert), CommonName: p.subject.CommonName, Subject: p.subject,
		SubjectDN: cert.Subject.String(), SANs: p.sans, Profile: p.profile, KeyID: keyID, KeySource: p.key.keySource,
		KeyType: p.key.pub.KeyType, PublicKeyPEM: string(p.key.pub.PEM), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
		CreatedAt: now, CreatedBy: username, RenewedFrom: p.renewedFrom, Fingerprint: pki.Fingerprint(cert)}
	if rec.SANs == nil {
		rec.SANs = []pki.SAN{}
	}
	if err := s.st.CreateCert(rec, certPEM); err != nil {
		return nil, err
	}
	if err := s.addUsage(keyID, store.KeyUsage{Kind: "cert", CAID: caID, Serial: rec.Serial, Label: p.subject.CommonName, At: now}); err != nil {
		return nil, err
	}
	s.log.Info("certificate issued", "ca", caID, "serial", rec.Serial, "cn", rec.CommonName, "keySource", rec.KeySource, "by", username)

	resp := map[string]any{"cert": viewCert(rec), "certificatePem": string(certPEM), "chainPem": string(chain)}
	if p.key.generated {
		resp["privateKeyPem"] = string(p.key.plainPEM)
		if p.p12Password != "" {
			p12, err := s.ssl.PKCS12(ctx, p.key.plainPEM, certPEM, chain, p.p12Password, p.subject.CommonName)
			if err != nil {
				s.log.Error("PKCS#12 export failed", "err", err)
			} else {
				resp["pkcs12Base64"] = base64.StdEncoding.EncodeToString(p12)
			}
		}
	}
	return resp, nil
}

// ---- renew ----

func (s *Server) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Days   int `json:"days"`
		NewKey *struct {
			KeyType string `json:"keyType"`
		} `json:"newKey"`
		RevokeOld      bool   `json:"revokeOld"`
		PKCS12Password string `json:"pkcs12Password"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Days < 1 || req.Days > maxCertDays {
		s.fail(w, badRequest("validity must be between 1 and %d days", maxCertDays))
		return
	}
	caID, serial := r.PathValue("id"), r.PathValue("serial")
	if caID == store.SelfSignedID && req.RevokeOld {
		s.fail(w, badRequest("self-signed certificates cannot be revoked (there is no CA to publish a CRL)"))
		return
	}
	u := currentUser(r)
	s.st.Lock()
	old := s.st.Cert(caID, serial)
	var oc store.Cert
	if old != nil {
		oc = *old
	}
	s.st.Unlock()
	if old == nil {
		s.fail(w, notFound("certificate"))
		return
	}
	var rk *resolvedKey
	var err error
	if req.NewKey != nil {
		rk, err = s.resolveKey(r.Context(), KeySpec{Source: "generate", KeyType: req.NewKey.KeyType}, forLeaf, oc.CommonName, u.Username)
	} else {
		pub, perr := pki.PubInfoFromPEM([]byte(oc.PublicKeyPEM))
		if perr != nil {
			s.fail(w, perr)
			return
		}
		src := "existing"
		if oc.KeyID == "" {
			src = "csr"
		}
		rk = &resolvedKey{pub: pub, keySource: src, existing: oc.KeyID}
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.issueLeaf(r.Context(), caID, leafParams{subject: oc.Subject, sans: oc.SANs, profile: oc.Profile, days: req.Days,
		key: rk, renewedFrom: oc.Serial, p12Password: req.PKCS12Password}, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	newSerial := res["cert"].(certView).Serial
	s.st.Lock()
	defer s.st.Unlock()
	if cur := s.st.Cert(caID, serial); cur != nil {
		nc := *cur
		nc.RenewedTo = newSerial
		if err := s.st.SaveCert(&nc); err != nil {
			s.fail(w, err)
			return
		}
		if req.RevokeOld && !nc.Revoked {
			if err := s.revoke(r.Context(), &nc, "superseded"); err != nil {
				s.fail(w, err)
				return
			}
		}
	}
	writeJSON(w, 201, res)
}

// ---- revoke ----

var revocationReasons = map[string]bool{"unspecified": true, "keyCompromise": true, "caCompromise": true,
	"affiliationChanged": true, "superseded": true, "cessationOfOperation": true}

func (s *Server) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	var req struct{ Reason string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Reason == "" {
		req.Reason = "unspecified"
	}
	if !revocationReasons[req.Reason] {
		s.fail(w, badRequest("invalid revocation reason"))
		return
	}
	if r.PathValue("id") == store.SelfSignedID {
		s.fail(w, badRequest("self-signed certificates cannot be revoked (there is no CA to publish a CRL)"))
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	c := s.st.Cert(r.PathValue("id"), r.PathValue("serial"))
	if c == nil {
		s.fail(w, notFound("certificate"))
		return
	}
	if c.Revoked {
		s.fail(w, conflict("certificate is already revoked"))
		return
	}
	nc := *c
	if err := s.revoke(r.Context(), &nc, req.Reason); err != nil {
		s.fail(w, err)
		return
	}
	s.log.Warn("certificate revoked", "ca", nc.CAID, "serial", nc.Serial, "cn", nc.CommonName, "reason", req.Reason, "by", currentUser(r).Username)
	writeJSON(w, 200, viewCert(&nc))
}

// revoke marks a cert revoked and regenerates the CRL. The record is only persisted if the CRL
// could be produced. Caller holds the lock; c is a copy.
func (s *Server) revoke(ctx context.Context, c *store.Cert, reason string) error {
	ca := s.st.CA(c.CAID)
	if ca == nil {
		return notFound("CA")
	}
	prev := s.st.Cert(c.CAID, c.Serial)
	now := time.Now().UTC()
	c.Revoked, c.RevokedAt, c.RevocationReason = true, &now, reason
	if err := s.st.SaveCert(c); err != nil {
		return err
	}
	if err := s.regenCRL(ctx, ca); err != nil {
		if prev != nil {
			_ = s.st.SaveCert(prev) // roll back
		}
		return err
	}
	return nil
}

// ---- downloads ----

func (s *Server) handleDownloadCert(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	c := s.st.Cert(r.PathValue("id"), r.PathValue("serial"))
	if c == nil {
		s.fail(w, notFound("certificate"))
		return
	}
	certPEM, err := s.st.CertPEM(c.CAID, c.Serial)
	if err != nil {
		s.fail(w, err)
		return
	}
	base := safeFilename(c.CommonName)
	switch r.PathValue("file") {
	case "cert.pem":
		sendFile(w, base+".crt", "application/x-pem-file", certPEM)
	case "cert.der":
		der, err := pki.CertDER(certPEM)
		if err != nil {
			s.fail(w, err)
			return
		}
		sendFile(w, base+".der", "application/pkix-cert", der)
	case "fullchain.pem", "chain.pem":
		if c.CAID == store.SelfSignedID {
			if r.PathValue("file") == "chain.pem" {
				s.fail(w, notFound("chain (self-signed certificates have no issuer chain)"))
			} else {
				sendFile(w, base+"-fullchain.pem", "application/x-pem-file", certPEM)
			}
			return
		}
		chain, err := s.st.CAFile(c.CAID, "chain.pem")
		if err != nil {
			s.fail(w, err)
			return
		}
		if r.PathValue("file") == "chain.pem" {
			sendFile(w, base+"-chain.pem", "application/x-pem-file", chain)
		} else {
			sendFile(w, base+"-fullchain.pem", "application/x-pem-file", append(append([]byte{}, certPEM...), chain...))
		}
	default:
		s.fail(w, notFound("file"))
	}
}

// ---- CSR parse ----

func (s *Server) handleParseCSR(w http.ResponseWriter, r *http.Request) {
	var req struct{ CSR string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	csr, err := pki.ParseCSR([]byte(req.CSR))
	if err != nil {
		s.fail(w, badRequest("%v", err))
		return
	}
	if err := csr.CheckSignature(); err != nil {
		s.fail(w, badRequest("CSR signature does not verify"))
		return
	}
	sans := []pki.SAN{}
	for _, d := range csr.DNSNames {
		sans = append(sans, pki.SAN{Type: "DNS", Value: d})
	}
	for _, ip := range csr.IPAddresses {
		sans = append(sans, pki.SAN{Type: "IP", Value: ip.String()})
	}
	keyType := "unknown"
	if pub, err := pki.PubInfoFromPEM(pemPub(csr.RawSubjectPublicKeyInfo)); err == nil {
		keyType = pub.KeyType
	}
	writeJSON(w, 200, map[string]any{"subject": pki.SubjectFromName(csr.Subject), "sans": sans, "keyType": keyType})
}

func pemPub(spki []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
}
