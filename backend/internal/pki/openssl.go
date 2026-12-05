// Package pki wraps the openssl CLI. Private key material is only ever handed to openssl through
// anonymous pipes (/dev/fd/N); only public data (certificates, public keys, configs) touches temp files.
package pki

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type OpenSSL struct {
	Path string
}

// Secret is a sensitive input passed via a pipe. Its path inside openssl args is FD(i) where i is
// the index in the secrets slice.
func FD(i int) string { return fmt.Sprintf("/dev/fd/%d", 3+i) }

func (o *OpenSSL) run(ctx context.Context, args []string, secrets ...[]byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.Path, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Stdin = nil
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "RANDFILE=/dev/null"}

	var writers []*os.File
	for range secrets {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
		writers = append(writers, w)
	}
	closeAll := func() {
		for _, f := range cmd.ExtraFiles {
			f.Close()
		}
		for _, w := range writers {
			w.Close()
		}
	}
	if err := cmd.Start(); err != nil {
		closeAll()
		return nil, fmt.Errorf("starting openssl: %w", err)
	}
	for _, f := range cmd.ExtraFiles {
		f.Close() // child holds its own copy
	}
	for i, w := range writers {
		go func(w *os.File, data []byte) {
			_, _ = w.Write(data)
			w.Close()
		}(w, secrets[i])
	}
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 600 {
			msg = msg[:600]
		}
		return nil, &Error{Args: args[0], Msg: msg}
	}
	return stdout.Bytes(), nil
}

// Error is an openssl failure; Msg is openssl's stderr.
type Error struct {
	Args string
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("openssl %s failed: %s", e.Args, e.Msg) }

func (o *OpenSSL) Version(ctx context.Context) (string, error) {
	out, err := o.run(ctx, []string{"version"})
	return strings.TrimSpace(string(out)), err
}

// ---- keys ----

// GeneratableKeyTypes are the only key types CertGiver accepts, whether generated, pasted,
// imported with a CA or contained in a CSR: classic types that are strong and broadly
// TLS-compatible, plus the post-quantum ML-DSA-87 (FIPS 204).
var GeneratableKeyTypes = []string{"EC-P384", "RSA-3072", "RSA-4096", "ML-DSA-87"}

// mlDSAFormats makes openssl write ML-DSA private keys in the compact, portable seed-only PKCS#8
// form (falling back to the expanded key when no seed is available). Ignored for other key types.
var mlDSAFormats = []string{"-provparam", "ml-dsa.output_formats=seed-only,priv-only"}

func IsGeneratable(t string) bool {
	for _, k := range GeneratableKeyTypes {
		if k == t {
			return true
		}
	}
	return false
}

// GenerateKey returns an unencrypted PKCS#8 PEM private key.
func (o *OpenSSL) GenerateKey(ctx context.Context, keyType string) ([]byte, error) {
	var args []string
	switch keyType {
	case "RSA-3072":
		args = []string{"genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"}
	case "RSA-4096":
		args = []string{"genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"}
	case "EC-P384":
		args = []string{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-pkeyopt", "ec_param_enc:named_curve"}
	case "ML-DSA-87":
		args = append([]string{"genpkey", "-algorithm", "ML-DSA-87"}, mlDSAFormats...)
	default:
		return nil, fmt.Errorf("unsupported key type %q", keyType)
	}
	return o.run(ctx, args)
}

// NormalizeKey decrypts (if needed) a user-supplied PEM key and returns it as unencrypted PKCS#8 PEM.
func (o *OpenSSL) NormalizeKey(ctx context.Context, pem []byte, passphrase string) ([]byte, error) {
	if !bytes.Contains(pem, []byte("PRIVATE KEY-----")) {
		return nil, errors.New("not a PEM private key")
	}
	args := append([]string{"pkey", "-in", FD(0), "-passin", "fd:" + fdNum(1)}, mlDSAFormats...)
	out, err := o.run(ctx, args, pem, []byte(passphrase+"\n"))
	if err != nil {
		var oe *Error
		if errors.As(err, &oe) && (strings.Contains(oe.Msg, "bad decrypt") || strings.Contains(oe.Msg, "decrypt") || strings.Contains(oe.Msg, "pass")) {
			return nil, errors.New("could not decrypt private key: wrong or missing passphrase")
		}
		return nil, errors.New("could not read private key (unsupported or malformed PEM)")
	}
	return out, nil
}

func fdNum(i int) string { return fmt.Sprintf("%d", 3+i) }

// PublicKey returns the SPKI PEM for a private key.
func (o *OpenSSL) PublicKey(ctx context.Context, keyPEM []byte) ([]byte, error) {
	return o.run(ctx, []string{"pkey", "-in", FD(0), "-pubout"}, keyPEM)
}

// ---- CSR ----

// CSRPublicKey verifies a CSR's self-signature and returns its public key PEM.
func (o *OpenSSL) CSRPublicKey(ctx context.Context, csrPEM []byte) ([]byte, error) {
	dir, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "req.csr")
	if err := os.WriteFile(p, csrPEM, 0o600); err != nil {
		return nil, err
	}
	if _, err := o.run(ctx, []string{"req", "-in", p, "-verify", "-noout"}); err != nil {
		return nil, errors.New("CSR is malformed or its signature does not verify")
	}
	return o.run(ctx, []string{"req", "-in", p, "-pubkey", "-noout"})
}

// ---- signing ----

type SignRequest struct {
	SubjectArg   string // -subj formatted DN
	PublicKeyPEM []byte // subject public key
	IssuerCert   []byte // nil => self-signed (PublicKeyPEM must belong to IssuerKey)
	IssuerKey    []byte // unencrypted PEM
	Digest       string // "sha256", "sha384", "sha512" or "" (ML-DSA: no separate digest)
	Days         int
	SerialHex    string
	ExtConfig    string // contents of an extensions file with section [ext]
}

// Sign issues a certificate and returns it as PEM.
func (o *OpenSSL) Sign(ctx context.Context, r SignRequest) ([]byte, error) {
	dir, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ext := filepath.Join(dir, "ext.cnf")
	if err := os.WriteFile(ext, []byte(r.ExtConfig), 0o600); err != nil {
		return nil, err
	}
	args := []string{"x509", "-new", "-subj", r.SubjectArg, "-days", fmt.Sprint(r.Days),
		"-set_serial", "0x" + r.SerialHex, "-extfile", ext, "-extensions", "ext"}
	if r.Digest != "" {
		args = append(args, "-"+r.Digest)
	}
	if r.IssuerCert == nil {
		args = append(args, "-key", FD(0))
	} else {
		pub := filepath.Join(dir, "subject.pub")
		ca := filepath.Join(dir, "issuer.crt")
		if err := os.WriteFile(pub, r.PublicKeyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(ca, r.IssuerCert, 0o600); err != nil {
			return nil, err
		}
		args = append(args, "-force_pubkey", pub, "-CA", ca, "-CAkey", FD(0))
	}
	return o.run(ctx, args, r.IssuerKey)
}

// RevokedEntry is one revoked certificate for CRL generation.
type RevokedEntry struct {
	SerialHex string
	NotAfter  time.Time
	RevokedAt time.Time
	Reason    string
}

// GenCRL builds a CRL signed by the CA, valid for `days`.
func (o *OpenSSL) GenCRL(ctx context.Context, caCert, caKey []byte, digest string, crlNumber int64, days int, entries []RevokedEntry) ([]byte, error) {
	dir, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var idx strings.Builder
	for _, e := range entries {
		serial := strings.ToUpper(e.SerialHex)
		if len(serial)%2 == 1 {
			serial = "0" + serial
		}
		reason := e.Reason
		if reason == "caCompromise" {
			reason = "CACompromise" // openssl's spelling
		}
		fmt.Fprintf(&idx, "R\t%s\t%s,%s\t%s\tunknown\t/CN=revoked\n",
			asn1Time(e.NotAfter), asn1Time(e.RevokedAt), reason, serial)
	}
	files := map[string]string{
		"index.txt":      idx.String(),
		"index.txt.attr": "unique_subject = no\n",
		"crlnumber":      fmt.Sprintf("%04X\n", crlNumber),
		"ca.crt":         string(caCert),
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			return nil, err
		}
	}
	md := digest
	if md == "" {
		md = "default"
	}
	cnf := fmt.Sprintf(`[ca]
default_ca = d
[d]
database = %[1]s/index.txt
crlnumber = %[1]s/crlnumber
default_md = %[2]s
default_crl_days = %[3]d
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
`, dir, md, days)
	if err := os.WriteFile(filepath.Join(dir, "ca.cnf"), []byte(cnf), 0o600); err != nil {
		return nil, err
	}
	return o.run(ctx, []string{"ca", "-gencrl", "-batch", "-config", filepath.Join(dir, "ca.cnf"),
		"-cert", filepath.Join(dir, "ca.crt"), "-keyfile", FD(0)}, caKey)
}

func asn1Time(t time.Time) string {
	t = t.UTC()
	if t.Year() >= 2050 {
		return t.Format("20060102150405Z")
	}
	return t.Format("060102150405Z")
}

// PKCS12 builds a PKCS#12 bundle (AES-256 / PBKDF2, OpenSSL 3 defaults).
func (o *OpenSSL) PKCS12(ctx context.Context, keyPEM, certPEM, chainPEM []byte, password, name string) ([]byte, error) {
	dir, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cp := filepath.Join(dir, "cert.pem")
	ch := filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(ch, chainPEM, 0o600); err != nil {
		return nil, err
	}
	args := []string{"pkcs12", "-export", "-inkey", FD(0), "-in", cp, "-name", name, "-passout", "fd:" + fdNum(1)}
	if len(bytes.TrimSpace(chainPEM)) > 0 {
		args = append(args, "-certfile", ch)
	}
	return o.run(ctx, args, keyPEM, []byte(password+"\n"))
}

// ---- helpers ----

func tempDir() (string, error) { return os.MkdirTemp("", "certgiver-") }

// NewSerial returns a random positive 127-bit serial as uppercase hex (even length).
func NewSerial() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[0] &= 0x7f
	b[0] |= 0x10 // avoid leading zero nibble so formatting is stable
	return strings.ToUpper(new(big.Int).SetBytes(b).Text(16)), nil
}
