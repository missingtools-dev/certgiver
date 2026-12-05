// Package api implements the HTTP API and serves the web UI.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"certgiver/internal/auth"
	"certgiver/internal/config"
	"certgiver/internal/pki"
	"certgiver/internal/secret"
	"certgiver/internal/store"
)

type Server struct {
	cfg  *config.Config
	st   *store.Store
	ssl  *pki.OpenSSL
	seal secret.Sealer
	sess *auth.Sessions
	thr  *auth.Throttle
	web  fs.FS
	log  *slog.Logger
}

func New(cfg *config.Config, st *store.Store, ssl *pki.OpenSSL, seal secret.Sealer, web fs.FS, log *slog.Logger) *Server {
	return &Server{cfg: cfg, st: st, ssl: ssl, seal: seal, sess: auth.NewSessions(), thr: auth.NewThrottle(), web: web, log: log}
}

const sessionCookie = "certgiver_session"

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
)

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	type route struct {
		pattern string
		h       http.HandlerFunc
		access  int
	}
	const (
		public = iota
		authed // any logged-in user, even with pending password change
		user   // any logged-in user with a current password
		admin
	)
	routes := []route{
		{"POST /api/auth/login", s.handleLogin, public},
		{"POST /api/auth/logout", s.handleLogout, authed},
		{"GET /api/auth/me", s.handleMe, authed},
		{"POST /api/auth/change-password", s.handleChangePassword, authed},

		{"GET /api/users", s.handleListUsers, admin},
		{"POST /api/users", s.handleCreateUser, admin},
		{"PATCH /api/users/{id}", s.handleUpdateUser, admin},
		{"POST /api/users/{id}/reset-password", s.handleResetPassword, admin},
		{"DELETE /api/users/{id}", s.handleDeleteUser, admin},

		{"GET /api/keys", s.handleListKeys, user},
		{"POST /api/keys", s.handleCreateKey, user},
		{"DELETE /api/keys/{id}", s.handleDeleteKey, admin},
		{"GET /api/keys/{id}/download", s.handleDownloadKey, admin},

		{"GET /api/cas", s.handleListCAs, user},
		{"GET /api/cas/{id}", s.handleGetCA, user},
		{"POST /api/cas", s.handleCreateCA, admin},
		{"POST /api/cas/import", s.handleImportCA, admin},
		{"DELETE /api/cas/{id}", s.handleDeleteCA, admin},
		{"GET /api/cas/{id}/download/{file}", s.handleDownloadCA, user},

		{"GET /api/certs", s.handleListCerts, user},
		{"GET /api/cas/{id}/certs/{serial}", s.handleGetCert, user},
		{"POST /api/cas/{id}/certs", s.handleIssueCert, user},
		{"POST /api/cas/{id}/certs/{serial}/renew", s.handleRenewCert, user},
		{"POST /api/cas/{id}/certs/{serial}/revoke", s.handleRevokeCert, user},
		{"GET /api/cas/{id}/certs/{serial}/download/{file}", s.handleDownloadCert, user},
		{"POST /api/csr/parse", s.handleParseCSR, user},

		{"GET /crl/{file}", s.handlePublicCRL, public},
		{"GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }, public},
	}
	for _, rt := range routes {
		h := rt.h
		switch rt.access {
		case authed:
			h = s.requireAuth(h, false, false)
		case user:
			h = s.requireAuth(h, true, false)
		case admin:
			h = s.requireAuth(h, true, true)
		}
		mux.HandleFunc(rt.pattern, h)
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	mux.HandleFunc("/", s.handleStatic)
	return s.middleware(mux)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-CertGiver") != "1" {
				writeErr(w, http.StatusForbidden, "missing X-CertGiver header")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "dur", time.Since(start))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// requireAuth resolves the session user. currentPw rejects users who must change their password;
// adminOnly rejects non-admins.
func (s *Server) requireAuth(h http.HandlerFunc, currentPw, adminOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		sess := s.sess.Get(c.Value)
		if sess == nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		s.st.Lock()
		u := s.st.User(sess.UserID)
		var cp store.User
		if u != nil {
			cp = *u
		}
		s.st.Unlock()
		if u == nil || cp.Disabled {
			s.sess.Delete(sess.Token)
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		if currentPw && cp.MustChangePassword {
			writeErr(w, http.StatusForbidden, "password_change_required")
			return
		}
		if adminOnly && cp.Role != auth.RoleAdmin {
			writeErr(w, http.StatusForbidden, "admin role required")
			return
		}
		ctx := context.WithValue(r.Context(), ctxUser, &cp)
		ctx = context.WithValue(ctx, ctxSession, sess)
		h(w, r.WithContext(ctx))
	}
}

func currentUser(r *http.Request) *store.User { return r.Context().Value(ctxUser).(*store.User) }
func currentSession(r *http.Request) *auth.Session {
	return r.Context().Value(ctxSession).(*auth.Session)
}

// ---- static UI ----

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p != "" {
		if st, err := fs.Stat(s.web, p); err == nil && !st.IsDir() {
			if strings.HasPrefix(p, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, s.web, p)
			return
		}
	}
	idx, err := fs.ReadFile(s.web, "index.html")
	if err != nil {
		http.Error(w, "web UI not built", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(idx)
}

// ---- helpers ----

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(format string, a ...any) error {
	return &apiError{http.StatusBadRequest, sprintf(format, a...)}
}
func notFound(what string) error { return &apiError{http.StatusNotFound, what + " not found"} }
func conflict(format string, a ...any) error {
	return &apiError{http.StatusConflict, sprintf(format, a...)}
}
func forbidden(msg string) error { return &apiError{http.StatusForbidden, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// fail maps an error to an HTTP response. Unknown errors are logged and reported generically,
// except openssl errors, whose stderr is useful to the user (and contains no secrets).
func (s *Server) fail(w http.ResponseWriter, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeErr(w, ae.status, ae.msg)
		return
	}
	var oe *pki.Error
	if errors.As(err, &oe) {
		s.log.Warn("openssl error", "err", err)
		writeErr(w, http.StatusUnprocessableEntity, oe.Error())
		return
	}
	s.log.Error("internal error", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error: "+err.Error())
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return badRequest("invalid JSON body: %v", err)
	}
	return nil
}

func sendFile(w http.ResponseWriter, name, ctype string, data []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeFilename(name)+`"`)
	w.Write(data)
}

func safeFilename(n string) string {
	var b strings.Builder
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		case r == '*':
			b.WriteString("wildcard")
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "download"
	}
	return b.String()
}
