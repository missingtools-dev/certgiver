package api

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"certgiver/internal/auth"
	"certgiver/internal/pki"
	"certgiver/internal/store"
)

var sprintf = fmt.Sprintf

const RecoveryUsername = "recovery-admin"

type userView struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	Role               string    `json:"role"`
	Disabled           bool      `json:"disabled"`
	MustChangePassword bool      `json:"mustChangePassword"`
	IsRecovery         bool      `json:"isRecovery"`
	CreatedAt          time.Time `json:"createdAt"`
}

func viewUser(u *store.User) userView {
	return userView{u.ID, u.Username, u.Role, u.Disabled, u.MustChangePassword, u.IsRecovery, u.CreatedAt}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	key := strings.ToLower(strings.TrimSpace(req.Username))
	if s.thr.Locked(key) {
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again in a few minutes")
		return
	}
	s.st.Lock()
	u := s.st.UserByName(key)
	var cp store.User
	if u != nil {
		cp = *u
	}
	s.st.Unlock()
	if u == nil {
		auth.CheckDummy(req.Password)
	}
	if u == nil || !auth.CheckPassword(cp.PasswordHash, req.Password) || cp.Disabled {
		s.thr.Fail(key)
		s.log.Warn("login failed", "username", key)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.thr.Success(key)
	sess := s.sess.Create(cp.ID)
	s.setSessionCookie(w, sess.Token, int(auth.SessionMax.Seconds()))
	s.log.Info("login", "username", cp.Username)
	writeJSON(w, 200, map[string]any{"user": viewUser(&cp)})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sess.Delete(currentSession(r).Token)
	s.setSessionCookie(w, "", -1)
	writeJSON(w, 200, struct{}{})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	var crl any
	if s.cfg.CRLBaseURL != "" {
		crl = s.cfg.CRLBaseURL
	}
	writeJSON(w, 200, map[string]any{
		"user": viewUser(currentUser(r)),
		"settings": map[string]any{
			"privateKeyDownloads": s.cfg.PrivateKeyDownloads,
			"keyEncryption":       s.cfg.KeyEncryption,
			"keyTypes":            pki.GeneratableKeyTypes,
			"minPasswordLength":   auth.MinPasswordLength,
			"maxCertDays":         maxCertDays,
			"maxCaDays":           maxCADays,
			"crlBaseUrl":          crl,
		},
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ CurrentPassword, NewPassword string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	cu := currentUser(r)
	if !auth.CheckPassword(cu.PasswordHash, req.CurrentPassword) {
		writeErr(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeErr(w, http.StatusBadRequest, "new password must differ from the current one")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	u := s.st.User(cu.ID)
	if u == nil {
		s.fail(w, notFound("user"))
		return
	}
	nu := *u
	nu.PasswordHash, nu.MustChangePassword = hash, false
	if err := s.st.SaveUser(&nu); err != nil {
		s.fail(w, err)
		return
	}
	s.sess.DeleteUser(nu.ID, currentSession(r).Token)
	s.log.Info("password changed", "username", nu.Username)
	writeJSON(w, 200, map[string]any{"user": viewUser(&nu)})
}

// ---- user management (admin) ----

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,63}$`)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	out := []userView{}
	for _, u := range s.st.Users() {
		out = append(out, viewUser(u))
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password, Role string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		writeErr(w, 400, "username must be 2-64 characters: lowercase letters, digits, '.', '_', '-', '@'")
		return
	}
	if req.Username == RecoveryUsername {
		writeErr(w, 400, "this username is reserved")
		return
	}
	if !auth.ValidRole(req.Role) {
		writeErr(w, 400, "role must be admin or cert_manager")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	if s.st.UserByName(req.Username) != nil {
		writeErr(w, 409, "username already exists")
		return
	}
	u := &store.User{ID: store.NewID(), Username: req.Username, Role: req.Role, PasswordHash: hash,
		MustChangePassword: true, CreatedAt: time.Now().UTC()}
	if err := s.st.SaveUser(u); err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("user created", "username", u.Username, "role", u.Role, "by", currentUser(r).Username)
	writeJSON(w, 201, viewUser(u))
}

// enabledAdmins counts enabled, non-recovery admins other than `except`.
func (s *Server) enabledAdmins(except string) int {
	n := 0
	for _, u := range s.st.Users() {
		if u.ID != except && u.Role == auth.RoleAdmin && !u.Disabled && !u.IsRecovery {
			n++
		}
	}
	return n
}

// targetUser loads a modifiable user (not self, not the recovery account). Caller holds the lock.
func (s *Server) targetUser(r *http.Request, allowSelf bool) (*store.User, error) {
	u := s.st.User(r.PathValue("id"))
	if u == nil {
		return nil, notFound("user")
	}
	if u.IsRecovery {
		return nil, forbidden("the recovery account is managed via the RECOVERY_ADMIN variable")
	}
	if !allowSelf && u.ID == currentUser(r).ID {
		return nil, forbidden("you cannot do this to your own account")
	}
	cp := *u
	return &cp, nil
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	u, err := s.targetUser(r, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if req.Role != nil {
		if !auth.ValidRole(*req.Role) {
			writeErr(w, 400, "role must be admin or cert_manager")
			return
		}
		u.Role = *req.Role
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}
	if (u.Role != auth.RoleAdmin || u.Disabled) && s.enabledAdmins(u.ID) == 0 {
		writeErr(w, 409, "at least one enabled admin must remain")
		return
	}
	if err := s.st.SaveUser(u); err != nil {
		s.fail(w, err)
		return
	}
	if u.Disabled {
		s.sess.DeleteUser(u.ID, "")
	}
	s.log.Info("user updated", "username", u.Username, "role", u.Role, "disabled", u.Disabled, "by", currentUser(r).Username)
	writeJSON(w, 200, viewUser(u))
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Password string }
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	u, err := s.targetUser(r, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	u.PasswordHash, u.MustChangePassword = hash, true
	if err := s.st.SaveUser(u); err != nil {
		s.fail(w, err)
		return
	}
	s.sess.DeleteUser(u.ID, "")
	s.log.Info("password reset", "username", u.Username, "by", currentUser(r).Username)
	writeJSON(w, 200, viewUser(u))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	s.st.Lock()
	defer s.st.Unlock()
	u, err := s.targetUser(r, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if u.Role == auth.RoleAdmin && !u.Disabled && s.enabledAdmins(u.ID) == 0 {
		writeErr(w, 409, "at least one enabled admin must remain")
		return
	}
	if err := s.st.DeleteUser(u.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.sess.DeleteUser(u.ID, "")
	s.log.Info("user deleted", "username", u.Username, "by", currentUser(r).Username)
	writeJSON(w, 200, struct{}{})
}
