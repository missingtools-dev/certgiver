// Package secret implements at-rest encryption of private key material.
package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"golang.org/x/crypto/argon2"

	"certgiver/internal/config"
)

// Sealer encrypts/decrypts small secrets (PEM private keys).
type Sealer interface {
	Mode() string
	Seal(plain []byte) ([]byte, error)
	Open(sealed []byte) ([]byte, error)
}

// envelope is the on-disk format of an encrypted key file.
type envelope struct {
	V     int    `json:"v"`
	Mode  string `json:"mode"`
	Nonce []byte `json:"nonce,omitempty"`
	Data  []byte `json:"data"`
}

// New builds the sealer configured by cfg. salt is a persistent per-instance random salt
// (used only for AES256-GCM key derivation).
func New(ctx context.Context, cfg *config.Config, salt []byte) (Sealer, error) {
	switch cfg.KeyEncryption {
	case config.EncNone:
		return plain{}, nil
	case config.EncAESGCM:
		key := argon2.IDKey([]byte(cfg.EncPassphrase), salt, 3, 64*1024, 4, 32)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return &aesGCM{gcm: gcm}, nil
	case config.EncKMS:
		var opts []func(*awsconfig.LoadOptions) error
		// Default the region to the one in the key ARN (arn:aws:kms:<region>:<acct>:key/<id>).
		if parts := strings.Split(cfg.KMSKeyARN, ":"); len(parts) > 3 && parts[3] != "" {
			opts = append(opts, awsconfig.WithRegion(parts[3]))
		}
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("loading AWS config: %w", err)
		}
		return &kmsSealer{client: kms.NewFromConfig(awsCfg), keyID: cfg.KMSKeyARN}, nil
	}
	return nil, fmt.Errorf("unknown encryption mode %q", cfg.KeyEncryption)
}

type plain struct{}

func (plain) Mode() string { return config.EncNone }
func (plain) Seal(p []byte) ([]byte, error) {
	return append([]byte(nil), p...), nil
}
func (plain) Open(s []byte) ([]byte, error) {
	if len(s) > 0 && s[0] == '{' {
		return nil, errors.New("key file is encrypted but KEY_ENCRYPTION=NONE")
	}
	return append([]byte(nil), s...), nil
}

type aesGCM struct{ gcm cipher.AEAD }

var aad = []byte("certgiver-private-key-v1")

func (a *aesGCM) Mode() string { return config.EncAESGCM }
func (a *aesGCM) Seal(p []byte) ([]byte, error) {
	nonce := make([]byte, a.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return json.Marshal(envelope{V: 1, Mode: config.EncAESGCM, Nonce: nonce, Data: a.gcm.Seal(nil, nonce, p, aad)})
}
func (a *aesGCM) Open(s []byte) ([]byte, error) {
	e, err := parseEnvelope(s, config.EncAESGCM)
	if err != nil {
		return nil, err
	}
	out, err := a.gcm.Open(nil, e.Nonce, e.Data, aad)
	if err != nil {
		return nil, errors.New("AES-GCM decryption failed (wrong KEY_ENCRYPTION_PASSPHRASE?)")
	}
	return out, nil
}

type kmsSealer struct {
	client *kms.Client
	keyID  string
}

var kmsContext = map[string]string{"app": "certgiver", "purpose": "private-key"}

func (k *kmsSealer) Mode() string { return config.EncKMS }
func (k *kmsSealer) Seal(p []byte) ([]byte, error) {
	out, err := k.client.Encrypt(context.Background(), &kms.EncryptInput{
		KeyId: aws.String(k.keyID), Plaintext: p, EncryptionContext: kmsContext,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS encrypt: %w", err)
	}
	return json.Marshal(envelope{V: 1, Mode: config.EncKMS, Data: out.CiphertextBlob})
}
func (k *kmsSealer) Open(s []byte) ([]byte, error) {
	e, err := parseEnvelope(s, config.EncKMS)
	if err != nil {
		return nil, err
	}
	out, err := k.client.Decrypt(context.Background(), &kms.DecryptInput{
		KeyId: aws.String(k.keyID), CiphertextBlob: e.Data, EncryptionContext: kmsContext,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS decrypt: %w", err)
	}
	return out.Plaintext, nil
}

func parseEnvelope(s []byte, want string) (*envelope, error) {
	if len(s) == 0 || s[0] != '{' {
		return nil, fmt.Errorf("key file is not encrypted but KEY_ENCRYPTION=%s", want)
	}
	var e envelope
	if err := json.Unmarshal(s, &e); err != nil {
		return nil, fmt.Errorf("corrupt encrypted key file: %w", err)
	}
	if e.Mode != want {
		return nil, fmt.Errorf("key file was encrypted with %s but KEY_ENCRYPTION=%s", e.Mode, want)
	}
	return &e, nil
}
