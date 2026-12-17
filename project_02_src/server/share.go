package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"securenote/api"
)

const maxShareLifetime = 30 * 24 * time.Hour

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	var owner int
	err := s.db.QueryRow(`SELECT 1 FROM notes WHERE id = ? AND owner_id = ?`, r.PathValue("id"), userID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	if err != nil {
		log.Println("check share note owner:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	var req api.ShareCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	now := time.Now().UTC()
	expiresAt, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil || !expiresAt.After(now) || expiresAt.After(now.Add(maxShareLifetime)) {
		writeError(w, http.StatusBadRequest, "expires_at must be in the future and within 30 days")
		return
	}
	if req.MaxAccess != nil && *req.MaxAccess < 1 {
		writeError(w, http.StatusBadRequest, "max_access must be greater than zero")
		return
	}

	var recipientID any
	var recipientWrappedKey, ephemeralPublicKey []byte
	recipient := normalizeUsername(req.Recipient)
	hasWrappedKey := req.RecipientWrappedKey != ""
	hasEphemeralKey := req.EphemeralPublicKey != ""
	if recipient == "" {
		if hasWrappedKey || hasEphemeralKey {
			writeError(w, http.StatusBadRequest, "recipient keys require a recipient")
			return
		}
	} else {
		if !hasWrappedKey || !hasEphemeralKey {
			writeError(w, http.StatusBadRequest, "recipient and both recipient keys are required")
			return
		}
		wrappedKey, wrappedOK := decodeB64(req.RecipientWrappedKey)
		ephemeralKey, ephemeralOK := decodeB64(req.EphemeralPublicKey)
		if !wrappedOK || len(wrappedKey) == 0 || !ephemeralOK || len(ephemeralKey) != x25519KeyLen {
			writeError(w, http.StatusBadRequest, "invalid recipient keys")
			return
		}
		recipientWrappedKey = wrappedKey
		ephemeralPublicKey = ephemeralKey

		var id string
		err := s.db.QueryRow(`SELECT id FROM users WHERE username = ?`, recipient).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusBadRequest, "recipient not found")
			return
		}
		if err != nil {
			log.Println("get share recipient:", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		recipientID = id
	}

	id, err := newID()
	if err != nil {
		log.Println("new share id:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	var maxAccess any
	if req.MaxAccess != nil {
		maxAccess = *req.MaxAccess
	}
	_, err = s.db.Exec(
		`INSERT INTO shares (id, note_id, expires_at, max_access, require_auth, recipient_id,
		                     recipient_wrapped_key, ephemeral_public_key, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, r.PathValue("id"), expiresAt.UTC().Format(time.RFC3339), maxAccess,
		req.RequireAuth, recipientID, recipientWrappedKey, ephemeralPublicKey, now.Format(time.RFC3339),
	)
	if err != nil {
		log.Println("create share:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, api.ShareCreateResponse{
		ShareID:   id,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleGetShare(w http.ResponseWriter, r *http.Request) {
	tx, err := s.db.Begin()
	if err != nil {
		log.Println("begin share access:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer tx.Rollback()

	var (
		filename, ciphertext, nonce []byte
		expiresAt                   string
		maxAccess                   sql.NullInt64
		accessCount, revoked        int
		requireAuth                 bool
		recipientID                 sql.NullString
		wrappedKey, ephemeralKey    []byte
	)
	err = tx.QueryRow(
		`SELECT n.filename, n.ciphertext, n.nonce, sh.expires_at, sh.max_access,
		        sh.access_count, sh.revoked, sh.require_auth, sh.recipient_id,
		        sh.recipient_wrapped_key, sh.ephemeral_public_key
		   FROM shares sh JOIN notes n ON n.id = sh.note_id
		  WHERE sh.id = ?`,
		r.PathValue("share_id"),
	).Scan(&filename, &ciphertext, &nonce, &expiresAt, &maxAccess, &accessCount,
		&revoked, &requireAuth, &recipientID, &wrappedKey, &ephemeralKey)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	if err != nil {
		log.Println("get share:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	expiry, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		log.Println("parse share expiry:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if revoked != 0 || !expiry.After(time.Now().UTC()) || (maxAccess.Valid && accessCount >= int(maxAccess.Int64)) {
		writeError(w, http.StatusGone, "share is no longer available")
		return
	}

	userID, authenticated := s.authenticatedUserID(r)
	if requireAuth && !authenticated {
		writeError(w, http.StatusUnauthorized, "missing or invalid token")
		return
	}
	if recipientID.Valid && (!authenticated || userID != recipientID.String) {
		writeError(w, http.StatusForbidden, "share is for another recipient")
		return
	}

	result, err := tx.Exec(
		`UPDATE shares SET access_count = access_count + 1
		  WHERE id = ? AND revoked = 0 AND expires_at > ?
		    AND (max_access IS NULL OR access_count < max_access)`,
		r.PathValue("share_id"), time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		log.Println("increment share access:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	updated, err := result.RowsAffected()
	if err != nil {
		log.Println("check share access update:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if updated != 1 {
		writeError(w, http.StatusGone, "share is no longer available")
		return
	}
	if err := tx.Commit(); err != nil {
		log.Println("commit share access:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	response := api.ShareAccessResponse{
		Filename:   string(filename),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
	}
	if recipientID.Valid {
		response.EphemeralPublicKey = base64.StdEncoding.EncodeToString(ephemeralKey)
		response.RecipientWrappedKey = base64.StdEncoding.EncodeToString(wrappedKey)
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.Exec(
		`UPDATE shares SET revoked = 1
		  WHERE id = ? AND note_id IN (SELECT id FROM notes WHERE owner_id = ?)`,
		r.PathValue("share_id"), userIDFromContext(r.Context()),
	)
	if err != nil {
		log.Println("revoke share:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	updated, err := result.RowsAffected()
	if err != nil {
		log.Println("check share revoke:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if updated == 0 {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
