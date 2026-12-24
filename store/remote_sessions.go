package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertRemoteSession inserts a new remote session and returns its row ID.
func (db *DB) InsertRemoteSession(s *model.RemoteSession) (int64, error) {
	if s.TenantID == 0 {
		s.TenantID = 1
	}
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO remote_sessions (session_id, agent_id, tenant_id,
			session_type, status, initiated_by, width, height,
			bytes_sent, bytes_recv, started_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.SessionID, s.AgentID, s.TenantID,
		s.SessionType, s.Status, s.InitiatedBy, s.Width, s.Height,
		s.BytesSent, s.BytesRecv, s.StartedAt, now,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	s.ID = id
	s.CreatedAt = now
	return id, nil
}

// GetRemoteSession returns a remote session by its session UUID, or nil if not found.
func (db *DB) GetRemoteSession(sessionID string) (*model.RemoteSession, error) {
	s := &model.RemoteSession{}
	var endedAt sql.NullTime
	err := db.conn.QueryRow(`
		SELECT id, session_id, agent_id, tenant_id, session_type,
			status, initiated_by, width, height, bytes_sent, bytes_recv,
			started_at, ended_at, created_at
		FROM remote_sessions WHERE session_id = ?`, sessionID,
	).Scan(&s.ID, &s.SessionID, &s.AgentID, &s.TenantID, &s.SessionType,
		&s.Status, &s.InitiatedBy, &s.Width, &s.Height, &s.BytesSent, &s.BytesRecv,
		&s.StartedAt, &endedAt, &s.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if endedAt.Valid {
		s.EndedAt = endedAt.Time
	}
	return s, nil
}

// UpdateRemoteSessionStatus updates the status of a remote session.
func (db *DB) UpdateRemoteSessionStatus(sessionID, status string) error {
	_, err := db.conn.Exec(`
		UPDATE remote_sessions SET status = ? WHERE session_id = ?`,
		status, sessionID)
	return err
}

// EndRemoteSession closes a remote session, recording final byte counts.
func (db *DB) EndRemoteSession(sessionID string, bytesSent, bytesRecv int64) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE remote_sessions
		SET status = 'closed', ended_at = ?, bytes_sent = ?, bytes_recv = ?
		WHERE session_id = ?`,
		now, bytesSent, bytesRecv, sessionID)
	return err
}

// ListRemoteSessions returns all remote sessions for a tenant, ordered by started_at DESC.
func (db *DB) ListRemoteSessions(tenantID int64) ([]model.RemoteSession, error) {
	query := `
		SELECT id, session_id, agent_id, tenant_id, session_type,
			status, initiated_by, width, height, bytes_sent, bytes_recv,
			started_at, ended_at, created_at
		FROM remote_sessions`
	var args []interface{}
	if tenantID != 0 {
		query += " WHERE tenant_id = ?"
		args = append(args, tenantID)
	}
	query += " ORDER BY started_at DESC"

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []model.RemoteSession
	for rows.Next() {
		var s model.RemoteSession
		var endedAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.SessionID, &s.AgentID, &s.TenantID, &s.SessionType,
			&s.Status, &s.InitiatedBy, &s.Width, &s.Height, &s.BytesSent, &s.BytesRecv,
			&s.StartedAt, &endedAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		if endedAt.Valid {
			s.EndedAt = endedAt.Time
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

// ListActiveRemoteSessions returns active or pending sessions for a given agent.
func (db *DB) ListActiveRemoteSessions(agentID string) ([]model.RemoteSession, error) {
	rows, err := db.conn.Query(`
		SELECT id, session_id, agent_id, tenant_id, session_type,
			status, initiated_by, width, height, bytes_sent, bytes_recv,
			started_at, ended_at, created_at
		FROM remote_sessions
		WHERE agent_id = ? AND status IN ('pending', 'active')
		ORDER BY started_at DESC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []model.RemoteSession
	for rows.Next() {
		var s model.RemoteSession
		var endedAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.SessionID, &s.AgentID, &s.TenantID, &s.SessionType,
			&s.Status, &s.InitiatedBy, &s.Width, &s.Height, &s.BytesSent, &s.BytesRecv,
			&s.StartedAt, &endedAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		if endedAt.Valid {
			s.EndedAt = endedAt.Time
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}
