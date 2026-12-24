package api

import (
	"github.com/saintzeroday/zds-core/auth"
	"net/http"
)

// Govern remote control and execution actions like agent-task dispatch.
func (s *Server) authorizePrivilegedAction(w http.ResponseWriter, r *http.Request) bool {
	user := userFromContext(r)
	if user == nil && s.apiKey == "" && s.authMgr == nil {
		return true
	} // legacy single-install mode
	if user == nil || (user.Role != auth.RoleAnalyst && user.Role != auth.RoleAdmin) {
		writeError(w, http.StatusForbidden, "insufficient permissions")
		return false
	}
	return true
}
