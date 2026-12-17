package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"securenote/api"
)

const x25519KeyLen = 32

// PUT /me/pubkey: đăng ký (hoặc thay) public key X25519 của chính mình.
// Server chỉ lưu khóa công khai; khóa riêng không bao giờ rời máy client.
// Lưu ý: đổi khóa thì các share đã tạo cho khóa cũ sẽ không mở được nữa.
func (s *Server) handlePutPubKey(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)

	var req api.PubKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	key, ok := decodeB64(req.PublicKey)
	// Khóa toàn số 0 là điểm bậc thấp của X25519 (cho ra bí mật chung vô nghĩa), từ chối luôn.
	if !ok || len(key) != x25519KeyLen || bytes.Equal(key, make([]byte, x25519KeyLen)) {
		writeError(w, http.StatusBadRequest, "public_key must be base64 of a 32-byte X25519 key")
		return
	}

	if _, err := s.db.Exec(`UPDATE users SET pubkey = ? WHERE id = ?`, key, userID); err != nil {
		log.Println("update pubkey:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, api.MessageResponse{Message: "ok"})
}

// GET /users/{username}/pubkey: lấy public key của người nhận (cần đăng nhập).
func (s *Server) handleGetPubKey(w http.ResponseWriter, r *http.Request) {
	username := normalizeUsername(r.PathValue("username"))

	var key []byte
	err := s.db.QueryRow(`SELECT pubkey FROM users WHERE username = ?`, username).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && len(key) == 0) {
		// Cùng một thông báo cho "không có người dùng" và "chưa đăng ký khóa".
		writeError(w, http.StatusNotFound, "public key not found")
		return
	}
	if err != nil {
		log.Println("get pubkey:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, api.PubKeyResponse{
		Username:  username,
		PublicKey: base64.StdEncoding.EncodeToString(key),
	})
}
