package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Subject holds distinguished-name fields.
type Subject struct {
	CommonName         string `json:"commonName"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizationalUnit,omitempty"`
	Country            string `json:"country,omitempty"`
	State              string `json:"state,omitempty"`
	Locality           string `json:"locality,omitempty"`
	Email              string `json:"email,omitempty"`
}

func (s *Subject) Trim() {
	for _, p := range []*string{&s.CommonName, &s.Organization, &s.OrganizationalUnit, &s.Country, &s.State, &s.Locality, &s.Email} {
		*p = strings.TrimSpace(*p)
	}
	s.Country = strings.ToUpper(s.Country)
}

func (s Subject) Validate() error {
	if s.CommonName == "" {
		return errors.New("common name is required")
	}
	if s.Country != "" && !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(s.Country) {
		return errors.New("country must be a 2-letter ISO code")
	}
	if s.Email != "" && !regexp.MustCompile(`^[^@\s]+@[^@\s]+$`).MatchString(s.Email) {
		return errors.New("invalid e-mail address")
	}
	for _, v := range []string{s.CommonName, s.Organization, s.OrganizationalUnit, s.State, s.Locality, s.Email} {
		if len(v) > 64 {
			return fmt.Errorf("subject field %q is longer than 64 characters", v)
		}
		if !utf8.ValidString(v) {
			return errors.New("subject fields must be valid UTF-8")
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return errors.New("subject fields must not contain control characters")
			}
		}
	}
	return nil
}

// Arg renders the subject in openssl's -subj syntax.
func (s Subject) Arg() string {
	var b strings.Builder
	add := func(k, v string) {
		if v == "" {
			return
		}
		b.WriteString("/" + k + "=")
		for _, r := range v {
			if strings.ContainsRune(`\/+=`, r) {
				b.WriteRune('\\')
			}
			b.WriteRune(r)
		}
	}
	add("C", s.Country)
	add("ST", s.State)
	add("L", s.Locality)
	add("O", s.Organization)
	add("OU", s.OrganizationalUnit)
	add("CN", s.CommonName)
	add("emailAddress", s.Email)
	return b.String()
}

var oidEmail = []int{1, 2, 840, 113549, 1, 9, 1}

func SubjectFromName(n pkix.Name) Subject {
	first := func(v []string) string {
		if len(v) > 0 {
			return v[0]
		}
		return ""
	}
	s := Subject{
		CommonName: n.CommonName, Organization: first(n.Organization), OrganizationalUnit: first(n.OrganizationalUnit),
		Country: first(n.Country), State: first(n.Province), Locality: first(n.Locality),
	}
	for _, a := range n.Names {
		if a.Type.Equal(oidEmail) {
			if v, ok := a.Value.(string); ok {
				s.Email = v
			}
		}
	}
	return s
}

// SAN is a subject alternative name entry.
type SAN struct {
	Type  string `json:"type"` // DNS | IP
	Value string `json:"value"`
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ParseSAN classifies and validates a SAN string. Wildcards are allowed only as the full left-most label.
func ParseSAN(v string) (SAN, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return SAN{}, errors.New("empty SAN")
	}
	if ip := net.ParseIP(v); ip != nil {
		return SAN{Type: "IP", Value: ip.String()}, nil
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	if len(v) > 253 {
		return SAN{}, fmt.Errorf("SAN %q too long", v)
	}
	labels := strings.Split(v, ".")
	for i, l := range labels {
		if i == 0 && l == "*" {
			if len(labels) < 3 {
				return SAN{}, fmt.Errorf("wildcard %q must have at least two labels after '*'", v)
			}
			continue
		}
		if !dnsLabel.MatchString(l) {
			return SAN{}, fmt.Errorf("invalid DNS name %q", v)
		}
	}
	return SAN{Type: "DNS", Value: v}, nil
}

// LeafExtConfig builds the [ext] section for an end-entity certificate. selfSigned omits the
// authority key identifier (the certificate is its own issuer).
func LeafExtConfig(profile string, sans []SAN, rsaKey, selfSigned bool, crlURL string) (string, error) {
	var eku string
	switch profile {
	case "server":
		eku = "serverAuth"
	case "client":
		eku = "clientAuth"
	case "server+client":
		eku = "serverAuth,clientAuth"
	default:
		return "", fmt.Errorf("invalid profile %q", profile)
	}
	ku := "critical,digitalSignature"
	if rsaKey {
		ku += ",keyEncipherment"
	}
	var b strings.Builder
	b.WriteString("[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=" + ku + "\nextendedKeyUsage=" + eku +
		"\nsubjectKeyIdentifier=hash\n")
	if !selfSigned {
		b.WriteString("authorityKeyIdentifier=keyid:always\n")
	}
	if crlURL != "" {
		b.WriteString("crlDistributionPoints=URI:" + crlURL + "\n")
	}
	if len(sans) > 0 {
		b.WriteString("subjectAltName=@alt\n[alt]\n")
		nd, ni := 0, 0
		for _, s := range sans {
			if s.Type == "IP" {
				ni++
				fmt.Fprintf(&b, "IP.%d=%s\n", ni, s.Value)
			} else {
				nd++
				fmt.Fprintf(&b, "DNS.%d=%s\n", nd, s.Value)
			}
		}
	}
	return b.String(), nil
}

// CAExtConfig builds the [ext] section for a CA certificate.
func CAExtConfig(selfSigned bool, pathLen *int, crlURL string) string {
	bc := "critical,CA:TRUE"
	if pathLen != nil {
		bc += fmt.Sprintf(",pathlen:%d", *pathLen)
	}
	s := "[ext]\nbasicConstraints=" + bc + "\nkeyUsage=critical,keyCertSign,cRLSign,digitalSignature\nsubjectKeyIdentifier=hash\n"
	if !selfSigned {
		s += "authorityKeyIdentifier=keyid:always\n"
		if crlURL != "" {
			s += "crlDistributionPoints=URI:" + crlURL + "\n"
		}
	}
	return s
}

// ---- parsing public data ----

func ParseCertPEM(p []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(p)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}

// ParseCertsPEM parses all certificates in a PEM bundle.
func ParseCertsPEM(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, p = pem.Decode(p)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func CertToPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func CertDER(p []byte) ([]byte, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, errors.New("bad PEM")
	}
	return b.Bytes, nil
}

func ParseCSR(p []byte) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(p)
	if b == nil || (b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("not a PEM certificate signing request")
	}
	return x509.ParseCertificateRequest(b.Bytes)
}

// PubInfo describes a public key.
type PubInfo struct {
	KeyType     string
	Fingerprint string // hex sha256 of SPKI DER
	PEM         []byte
	IsRSA       bool
}

func PubInfoFromPEM(p []byte) (*PubInfo, error) {
	b, _ := pem.Decode(p)
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PEM public key")
	}
	pk, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	return pubInfo(pk, b.Bytes)
}

func PubInfoFromCert(c *x509.Certificate) (*PubInfo, error) {
	return pubInfo(c.PublicKey, c.RawSubjectPublicKeyInfo)
}

func pubInfo(pk any, spki []byte) (*PubInfo, error) {
	info := &PubInfo{PEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})}
	sum := sha256.Sum256(spki)
	info.Fingerprint = hex.EncodeToString(sum[:])
	switch k := pk.(type) {
	case *rsa.PublicKey:
		info.KeyType = fmt.Sprintf("RSA-%d", k.N.BitLen())
		info.IsRSA = true
	case *ecdsa.PublicKey:
		info.KeyType = "EC-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	case ed25519.PublicKey:
		info.KeyType = "Ed25519"
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			info.KeyType = "ML-DSA-44"
		case mldsa.MLDSA65():
			info.KeyType = "ML-DSA-65"
		case mldsa.MLDSA87():
			info.KeyType = "ML-DSA-87"
		default:
			return nil, errors.New("unsupported ML-DSA parameter set")
		}
	default:
		return nil, errors.New("unsupported public key algorithm")
	}
	return info, nil
}

// AllowedKeyTypesText lists the accepted key types for messages.
func AllowedKeyTypesText() string {
	n := len(GeneratableKeyTypes)
	return strings.Join(GeneratableKeyTypes[:n-1], ", ") + " or " + GeneratableKeyTypes[n-1]
}

// IsWeakKeyType reports key types that are no longer considered secure: RSA below 3072 bits and
// EC curves below P-384. Existing keys of these types are kept but frozen (no new use).
func IsWeakKeyType(keyType string) bool {
	switch keyType {
	case "EC-P192", "EC-P224", "EC-P256":
		return true
	}
	if bits, ok := strings.CutPrefix(keyType, "RSA-"); ok {
		n, err := strconv.Atoi(bits)
		return err == nil && n < 3072
	}
	return false
}

// WeakKeyError is the message for a key type that is no longer considered secure.
func WeakKeyError(keyType string) error {
	return fmt.Errorf("%s keys are no longer considered secure and are not accepted. Use %s.",
		keyType, AllowedKeyTypesText())
}

// AcceptableKey checks any key before new use (generated, pasted, imported, CSR, or a stored key
// being reused). Only types that are both strong and broadly compatible with TLS clients pass
// (P-521 and Ed25519 are rejected by Chromium-based browsers).
func AcceptableKey(keyType string) error {
	if IsGeneratable(keyType) {
		return nil
	}
	if IsWeakKeyType(keyType) {
		return WeakKeyError(keyType)
	}
	return fmt.Errorf("key type %s is not supported; allowed key types: %s", keyType, AllowedKeyTypesText())
}

// IsPostQuantum reports whether a key type is a post-quantum (ML-DSA) signature key.
func IsPostQuantum(keyType string) bool { return strings.HasPrefix(keyType, "ML-DSA-") }

// SameFamily enforces separate hierarchies: post-quantum CAs sign only post-quantum keys and
// classic CAs only classic keys, so a chain is never weaker than its strongest link suggests.
func SameFamily(issuerKeyType, subjectKeyType string) error {
	if IsPostQuantum(issuerKeyType) == IsPostQuantum(subjectKeyType) {
		return nil
	}
	if IsPostQuantum(issuerKeyType) {
		return fmt.Errorf("a post-quantum (%s) CA can only sign post-quantum keys (ML-DSA-87), not %s", issuerKeyType, subjectKeyType)
	}
	return fmt.Errorf("a classic (%s) CA cannot sign post-quantum keys (%s); use a post-quantum CA", issuerKeyType, subjectKeyType)
}

// DigestFor returns the signature digest appropriate for an issuer key type ("" = the algorithm
// has its own, as with ML-DSA and Ed25519).
func DigestFor(issuerKeyType string) string {
	if IsPostQuantum(issuerKeyType) {
		return ""
	}
	switch issuerKeyType {
	case "EC-P384":
		return "sha384"
	case "EC-P521":
		return "sha512"
	case "Ed25519":
		return ""
	}
	return "sha256"
}

func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func SerialHex(c *x509.Certificate) string {
	return strings.ToUpper(c.SerialNumber.Text(16))
}
