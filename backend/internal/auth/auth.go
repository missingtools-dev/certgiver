// Package auth provides password hashing, in-memory sessions and login throttling.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	RoleAdmin       = "admin"
	RoleCertManager = "cert_manager"

	MinPasswordLength = 12
	SessionIdle       = 30 * time.Minute
	SessionMax        = 12 * time.Hour
)

func ValidRole(r string) bool { return r == RoleAdmin || r == RoleCertManager }

// ---- passwords (argon2id, PHC string format) ----

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
)

func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h)), nil
}

func CheckPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is used to spend comparable time when the user does not exist.
var dummyHash, _ = HashPassword("certgiver-dummy-password")

func CheckDummy(pw string) { CheckPassword(dummyHash, pw) }

func ValidatePassword(pw string) error {
	if len([]rune(pw)) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if len(pw) > 256 {
		return errors.New("password is too long")
	}
	return nil
}

// GeneratePassword returns a random password from an unambiguous alphabet.
func GeneratePassword(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// ---- sessions ----

type Session struct {
	Token    string
	UserID   string
	Created  time.Time
	LastSeen time.Time
}

type Sessions struct {
	mu sync.Mutex
	m  map[string]*Session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]*Session{}} }

func (s *Sessions) Create(userID string) *Session {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	now := time.Now()
	sess := &Session{Token: base64.RawURLEncoding.EncodeToString(b), UserID: userID, Created: now, LastSeen: now}
	s.mu.Lock()
	s.m[sess.Token] = sess
	s.mu.Unlock()
	return sess
}

// Get returns a valid session and refreshes its idle timer.
func (s *Sessions) Get(token string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[token]
	if !ok {
		return nil
	}
	now := time.Now()
	if now.Sub(sess.LastSeen) > SessionIdle || now.Sub(sess.Created) > SessionMax {
		delete(s.m, token)
		return nil
	}
	sess.LastSeen = now
	return sess
}

func (s *Sessions) Delete(token string) {
	s.mu.Lock()
	delete(s.m, token)
	s.mu.Unlock()
}

// DeleteUser drops all sessions of a user, optionally keeping one token.
func (s *Sessions) DeleteUser(userID, keep string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for t, sess := range s.m {
		if sess.UserID == userID && t != keep {
			delete(s.m, t)
		}
	}
}

func (s *Sessions) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for t, sess := range s.m {
		if now.Sub(sess.LastSeen) > SessionIdle || now.Sub(sess.Created) > SessionMax {
			delete(s.m, t)
		}
	}
}

// ---- login throttling ----

// Throttle locks a key (username or client IP) for a while after repeated failures.
type Throttle struct {
	mu sync.Mutex
	m  map[string]*attempts
}

type attempts struct {
	fails       int
	lockedUntil time.Time
	last        time.Time
}

func NewThrottle() *Throttle { return &Throttle{m: map[string]*attempts{}} }

const (
	maxFails   = 5
	lockPeriod = 5 * time.Minute
)

func (t *Throttle) Locked(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.m[key]
	return ok && time.Now().Before(a.lockedUntil)
}

func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.m[key]
	if !ok || time.Since(a.last) > lockPeriod {
		a = &attempts{}
		t.m[key] = a
	}
	a.fails++
	a.last = time.Now()
	if a.fails >= maxFails {
		a.lockedUntil = time.Now().Add(lockPeriod)
		a.fails = 0
	}
}

func (t *Throttle) Success(key string) {
	t.mu.Lock()
	delete(t.m, key)
	t.mu.Unlock()
}
