package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"securenote/api"
)

// GET /shared-with-me: các share còn hiệu lực mà mình là người nhận được chỉ định.
func (s *Server) handleSharedWithMe(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	now := time.Now().UTC().Format(time.RFC3339)

	rows, err := s.db.Query(
		`SELECT sh.id, n.filename, u.username, sh.expires_at
		   FROM shares sh
		   JOIN notes n ON n.id = sh.note_id
		   JOIN users u ON u.id = n.owner_id
		  WHERE sh.recipient_id = ? AND sh.revoked = 0 AND sh.expires_at > ?
		    AND (sh.max_access IS NULL OR sh.access_count < sh.max_access)
		  ORDER BY sh.created_at DESC, sh.rowid DESC`,
		userID, now,
	)
	if err != nil {
		log.Println("shared-with-me:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rows.Close()

	items := []api.SharedWithMeItem{} // luôn là mảng, không phải null
	for rows.Next() {
		var it api.SharedWithMeItem
		if err := rows.Scan(&it.ShareID, &it.Filename, &it.From, &it.ExpiresAt); err != nil {
			log.Println("scan shared-with-me:", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		log.Println("shared-with-me rows:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, api.SharedWithMeResponse{Shares: items})
}

// GET /notes/{id}/shares: chủ ghi chú xem mọi share của ghi chú (kể cả đã thu hồi hoặc hết hạn).
func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	noteID := r.PathValue("id")

	var one int
	err := s.db.QueryRow(`SELECT 1 FROM notes WHERE id = ? AND owner_id = ?`, noteID, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	if err != nil {
		log.Println("check note owner:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	rows, err := s.db.Query(
		`SELECT sh.id, sh.expires_at, sh.max_access, sh.access_count, sh.revoked, ru.username
		   FROM shares sh
		   LEFT JOIN users ru ON ru.id = sh.recipient_id
		  WHERE sh.note_id = ?
		  ORDER BY sh.created_at DESC, sh.rowid DESC`,
		noteID,
	)
	if err != nil {
		log.Println("list shares:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rows.Close()

	shares := []api.ShareInfo{}
	for rows.Next() {
		var (
			si        api.ShareInfo
			maxAccess sql.NullInt64
			revoked   int
			recipient sql.NullString
		)
		if err := rows.Scan(&si.ShareID, &si.ExpiresAt, &maxAccess, &si.AccessCount, &revoked, &recipient); err != nil {
			log.Println("scan share:", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if maxAccess.Valid {
			v := int(maxAccess.Int64)
			si.MaxAccess = &v
		}
		si.Revoked = revoked != 0
		if recipient.Valid {
			v := recipient.String
			si.Recipient = &v
		}
		shares = append(shares, si)
	}
	if err := rows.Err(); err != nil {
		log.Println("list shares rows:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, api.ShareListResponse{Shares: shares})
}
