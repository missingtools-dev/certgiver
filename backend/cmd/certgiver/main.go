// Command certgiver runs the private CA web application.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"certgiver/internal/api"
	"certgiver/internal/auth"
	"certgiver/internal/config"
	"certgiver/internal/pki"
	"certgiver/internal/secret"
	"certgiver/internal/store"
	"certgiver/internal/webui"
)

// Version is the release version; override at build time with -ldflags "-X main.Version=...".
var Version = "1.0.0"

const verifierText = "certgiver-encryption-verifier-v1"

func main() {
	level := slog.LevelInfo
	if os.Getenv("LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ssl := &pki.OpenSSL{Path: cfg.OpenSSLPath}
	ver, err := ssl.Version(ctx)
	if err != nil {
		return fmt.Errorf("openssl not usable: %w", err)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("opening data dir: %w", err)
	}
	seal, err := secret.New(ctx, cfg, st.System.Salt)
	if err != nil {
		return err
	}
	if err := checkEncryption(st, seal); err != nil {
		return err
	}
	log.Info("starting CertGiver", "version", Version, "openssl", ver, "dataDir", cfg.DataDir, "keyEncryption", cfg.KeyEncryption,
		"privateKeyDownloads", cfg.PrivateKeyDownloads, "crlBaseUrl", cfg.CRLBaseURL)

	if err := bootstrapUsers(st, cfg); err != nil {
		return err
	}
	certFile, keyFile, err := ensureTLS(ctx, st, ssl)
	if err != nil {
		return err
	}
	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading TLS certificate: %w", err)
	}
	fp := sha256.Sum256(tlsCert.Certificate[0])
	log.Info("HTTPS certificate", "file", certFile, "sha256", fmt.Sprintf("%X", fp))

	srv := api.New(cfg, st, ssl, seal, webui.FS(), log)
	go func() {
		srv.RefreshCRLs(ctx)
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.RefreshCRLs(ctx)
			}
		}
	}()

	hs := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.ListenPort),
		Handler:           srv.Handler(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCert}},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	log.Info("listening (HTTPS only)", "port", cfg.ListenPort)
	if err := hs.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// checkEncryption makes sure the configured mode and secret match what the stored data was
// written with, so misconfiguration fails at startup rather than at signing time.
func checkEncryption(st *store.Store, seal secret.Sealer) error {
	sys := st.System
	if sys.EncryptionMode != "" && sys.EncryptionMode != seal.Mode() {
		if len(st.Keys()) > 0 {
			return fmt.Errorf("stored private keys are encrypted with %s but KEY_ENCRYPTION=%s; refusing to start",
				sys.EncryptionMode, seal.Mode())
		}
		sys.EncryptionMode = "" // no keys yet: allow switching
	}
	if sys.EncryptionMode == "" {
		v, err := seal.Seal([]byte(verifierText))
		if err != nil {
			return fmt.Errorf("encryption self-test failed: %w", err)
		}
		sys.EncryptionMode, sys.Verifier = seal.Mode(), v
		return st.SaveSystem()
	}
	got, err := seal.Open(sys.Verifier)
	if err != nil {
		return fmt.Errorf("cannot decrypt with the configured key-encryption secret: %w", err)
	}
	if !bytes.Equal(got, []byte(verifierText)) {
		return errors.New("key-encryption secret does not match the one the data was written with")
	}
	return nil
}

func banner(lines ...string) {
	w := 0
	for _, l := range lines {
		w = max(w, len(l))
	}
	bar := strings.Repeat("*", w+4)
	fmt.Println(bar)
	for _, l := range lines {
		fmt.Printf("* %-*s *\n", w, l)
	}
	fmt.Println(bar)
}

func bootstrapUsers(st *store.Store, cfg *config.Config) error {
	now := time.Now().UTC()
	regular := 0
	for _, u := range st.Users() {
		if u.IsRecovery {
			if err := st.DeleteUser(u.ID); err != nil {
				return err
			}
			continue
		}
		regular++
	}
	if regular == 0 {
		pw := auth.GeneratePassword(20)
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		if err := st.SaveUser(&store.User{ID: store.NewID(), Username: "admin", Role: auth.RoleAdmin, PasswordHash: hash,
			MustChangePassword: true, CreatedAt: now}); err != nil {
			return err
		}
		banner("INITIAL ADMIN ACCOUNT CREATED",
			"username: admin",
			"password: "+pw,
			"You will be asked to change this password at first login.")
	}
	if cfg.RecoveryAdmin {
		pw := auth.GeneratePassword(20)
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		if err := st.SaveUser(&store.User{ID: store.NewID(), Username: api.RecoveryUsername, Role: auth.RoleAdmin,
			PasswordHash: hash, IsRecovery: true, CreatedAt: now}); err != nil {
			return err
		}
		banner("RECOVERY ADMIN ENABLED (RECOVERY_ADMIN=true)",
			"username: "+api.RecoveryUsername,
			"password: "+pw,
			"Restart without RECOVERY_ADMIN to remove this account.")
	}
	return nil
}

// ensureTLS creates a self-signed HTTPS certificate on first start unless one is provided.
func ensureTLS(ctx context.Context, st *store.Store, ssl *pki.OpenSSL) (string, string, error) {
	certFile, keyFile := st.TLSPaths()
	_, e1 := os.Stat(certFile)
	_, e2 := os.Stat(keyFile)
	if e1 == nil && e2 == nil {
		weak, generated := inspectTLSCert(certFile)
		switch {
		case !weak:
			return certFile, keyFile, nil
		case generated:
			slog.Warn("replacing the built-in HTTPS certificate: its key type is no longer considered secure")
			if err := os.Remove(certFile); err != nil {
				return "", "", err
			}
			if err := os.Remove(keyFile); err != nil {
				return "", "", err
			}
			e1, e2 = os.ErrNotExist, os.ErrNotExist
		default:
			slog.Warn("the provided HTTPS certificate uses a key type that is no longer considered secure; replace it",
				"file", certFile, "allowed", pki.AllowedKeyTypesText())
			return certFile, keyFile, nil
		}
	}
	if e1 == nil || e2 == nil {
		return "", "", fmt.Errorf("only one of %s / %s exists", certFile, keyFile)
	}
	key, err := ssl.GenerateKey(ctx, "EC-P384")
	if err != nil {
		return "", "", err
	}
	sans := []string{"DNS:localhost", "IP:127.0.0.1", "IP:::1"}
	if h, err := os.Hostname(); err == nil && h != "" {
		sans = append(sans, "DNS:"+h)
	}
	for _, extra := range strings.Split(os.Getenv("TLS_SANS"), ",") {
		extra = strings.TrimSpace(extra)
		if extra == "" {
			continue
		}
		san, err := pki.ParseSAN(extra)
		if err != nil {
			return "", "", fmt.Errorf("TLS_SANS: %w", err)
		}
		sans = append(sans, san.Type+":"+san.Value)
	}
	serial, _ := pki.NewSerial()
	cert, err := ssl.Sign(ctx, pki.SignRequest{SubjectArg: "/CN=certgiver", IssuerKey: key, Digest: "sha384", Days: 3650,
		SerialHex: serial, ExtConfig: "[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
			"extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nsubjectAltName=" + strings.Join(sans, ",") + "\n"})
	if err != nil {
		return "", "", fmt.Errorf("generating TLS certificate: %w", err)
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certFile, cert, 0o644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

// inspectTLSCert reports whether the HTTPS certificate has a weak key, and whether it is the
// built-in self-signed one (CN=certgiver), which may be regenerated automatically.
func inspectTLSCert(certFile string) (weak, generated bool) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return false, false
	}
	cert, err := pki.ParseCertPEM(raw)
	if err != nil {
		return false, false
	}
	pub, err := pki.PubInfoFromCert(cert)
	if err != nil || !pki.IsWeakKeyType(pub.KeyType) {
		return false, false
	}
	generated = cert.Subject.CommonName == "certgiver" && bytes.Equal(cert.RawSubject, cert.RawIssuer)
	return true, generated
}
