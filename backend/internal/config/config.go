// Package config reads runtime configuration from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	EncNone   = "NONE"
	EncAESGCM = "AES256-GCM"
	EncKMS    = "AWS-KMS"

	DownloadsDisabled  = "DISABLED"
	DownloadsAdminOnly = "ADMIN_ONLY"
)

type Config struct {
	DataDir             string
	ListenPort          int
	KeyEncryption       string
	EncPassphrase       string
	KMSKeyARN           string
	PrivateKeyDownloads string
	RecoveryAdmin       bool
	CRLBaseURL          string // e.g. https://pki.example.org ; empty = no CDP in certs
	OpenSSLPath         string
}

func Load() (*Config, error) {
	c := &Config{
		DataDir:             env("DATA_DIR", "/data"),
		KeyEncryption:       strings.ToUpper(env("KEY_ENCRYPTION", EncNone)),
		EncPassphrase:       os.Getenv("KEY_ENCRYPTION_PASSPHRASE"),
		KMSKeyARN:           os.Getenv("KEY_ENCRYPTION_KMS_KEY_ARN"),
		PrivateKeyDownloads: strings.ToUpper(env("PRIVATE_KEY_DOWNLOADS", DownloadsDisabled)),
		CRLBaseURL:          strings.TrimRight(os.Getenv("CRL_BASE_URL"), "/"),
		OpenSSLPath:         env("OPENSSL_PATH", "openssl"),
	}
	port, err := strconv.Atoi(env("LISTEN_PORT", "8443"))
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid LISTEN_PORT")
	}
	c.ListenPort = port

	switch strings.ToLower(os.Getenv("RECOVERY_ADMIN")) {
	case "", "false", "0", "no":
	case "true", "1", "yes":
		c.RecoveryAdmin = true
	default:
		return nil, fmt.Errorf("invalid RECOVERY_ADMIN (use true/false)")
	}

	switch c.KeyEncryption {
	case EncNone:
	case EncAESGCM:
		if len(c.EncPassphrase) < 16 {
			return nil, fmt.Errorf("KEY_ENCRYPTION=AES256-GCM requires KEY_ENCRYPTION_PASSPHRASE of at least 16 characters")
		}
	case EncKMS:
		if !strings.HasPrefix(c.KMSKeyARN, "arn:") {
			return nil, fmt.Errorf("KEY_ENCRYPTION=AWS-KMS requires KEY_ENCRYPTION_KMS_KEY_ARN to be a KMS key ARN")
		}
	default:
		return nil, fmt.Errorf("invalid KEY_ENCRYPTION %q (use NONE, AES256-GCM or AWS-KMS)", c.KeyEncryption)
	}

	switch c.PrivateKeyDownloads {
	case DownloadsDisabled, DownloadsAdminOnly:
	default:
		return nil, fmt.Errorf("invalid PRIVATE_KEY_DOWNLOADS %q (use DISABLED or ADMIN_ONLY)", c.PrivateKeyDownloads)
	}
	if c.CRLBaseURL != "" && !strings.HasPrefix(c.CRLBaseURL, "http://") && !strings.HasPrefix(c.CRLBaseURL, "https://") {
		return nil, fmt.Errorf("CRL_BASE_URL must start with http:// or https://")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
