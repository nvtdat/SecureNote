package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"securenote/api"
)

const (
	maxCiphertext  = 10 << 20 // 10 MB, tính sau khi giải mã base64
	maxNoteBody    = 14 << 20 // 10 MB sau base64 là khoảng 13,4 MB, cộng thêm phần JSON
	gcmNonceLen    = 12
	gcmTagLen      = 16
	maxWrappedKey  = 1024
	maxFilenameLen = 255
)

func decodeB64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

// validateFilename trả về chuỗi rỗng nếu hợp lệ. Cấm dấu phân cách đường dẫn để client
// không bị lừa ghi file ra ngoài thư mục đích khi tải ghi chú về.
func validateFilename(name string) string {
	n := utf8.RuneCountInString(name)
	if n < 1 || n > maxFilenameLen {
		return "filename must be 1-255 characters"
	}
	if name == "." || name == ".." {
		return "invalid filename"
	}
	bad := func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) }
	if strings.IndexFunc(name, bad) >= 0 {
		return "filename must not contain path separators or control characters"
	}
	return ""
}

// POST /notes: nhận ghi chú đã mã hóa ở client. Server không bao giờ thấy khóa AES dạng rõ.
func (s *Server) handleUploadNote(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, maxNoteBody)

	var req api.NoteUploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "note too large (max 10 MB)")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if msg := validateFilename(req.Filename); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	ciphertext, ok1 := decodeB64(req.Ciphertext)
	nonce, ok2 := decodeB64(req.Nonce)
	wrappedKey, ok3 := decodeB64(req.WrappedKey)
	wrapNonce, ok4 := decodeB64(req.WrapNonce)
	if !(ok1 && ok2 && ok3 && ok4) {
		writeError(w, http.StatusBadRequest, "ciphertext, nonce, wrapped_key and wrap_nonce must be base64")
		return
	}
	if len(ciphertext) > maxCiphertext {
		writeError(w, http.StatusRequestEntityTooLarge, "note too large (max 10 MB)")
		return
	}
	if len(ciphertext) < gcmTagLen {
		writeError(w, http.StatusBadRequest, "ciphertext too short")
		return
	}
	if len(nonce) != gcmNonceLen || len(wrapNonce) != gcmNonceLen {
		writeError(w, http.StatusBadRequest, "nonce and wrap_nonce must be 12 bytes")
		return
	}
	if len(wrappedKey) == 0 || len(wrappedKey) > maxWrappedKey {
		writeError(w, http.StatusBadRequest, "invalid wrapped_key")
		return
	}

	id, err := newID()
	if err != nil {
		log.Println("new id:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	_, err = s.db.Exec(
		`INSERT INTO notes (id, owner_id, filename, ciphertext, nonce, wrapped_key, wrap_nonce, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, userID, req.Filename, ciphertext, nonce, wrappedKey, wrapNonce,
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		log.Println("insert note:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, api.NoteUploadResponse{NoteID: id})
}

// GET /notes: liệt kê ghi chú của chính người dùng.
// size là số byte của bản đã mã hóa (gồm cả tag GCM); share_count chỉ đếm share còn hiệu lực.
func (s *Server) handleListNotes(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	now := time.Now().UTC().Format(time.RFC3339)

	rows, err := s.db.Query(
		`SELECT n.id, n.filename, length(n.ciphertext), n.created_at,
		        (SELECT COUNT(*) FROM shares sh
		          WHERE sh.note_id = n.id AND sh.revoked = 0 AND sh.expires_at > ?)
		   FROM notes n
		  WHERE n.owner_id = ?
		  ORDER BY n.created_at DESC`,
		now, userID,
	)
	if err != nil {
		log.Println("list notes:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rows.Close()

	notes := []api.NoteSummary{} // luôn trả mảng (không phải null) khi rỗng
	for rows.Next() {
		var n api.NoteSummary
		if err := rows.Scan(&n.NoteID, &n.Filename, &n.Size, &n.CreatedAt, &n.ShareCount); err != nil {
			log.Println("scan note:", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		notes = append(notes, n)
	}
	if err := rows.Err(); err != nil {
		log.Println("list notes rows:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, api.NoteListResponse{Notes: notes})
}

// GET /notes/{id}: chỉ chủ sở hữu tải được. Không phải của mình thì trả 404,
// không tiết lộ ghi chú đó có tồn tại hay không.
func (s *Server) handleGetNote(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	id := r.PathValue("id")

	var (
		filename                              string
		ciphertext, nonce, wrappedKey, wnonce []byte
	)
	err := s.db.QueryRow(
		`SELECT filename, ciphertext, nonce, wrapped_key, wrap_nonce
		   FROM notes WHERE id = ? AND owner_id = ?`,
		id, userID,
	).Scan(&filename, &ciphertext, &nonce, &wrappedKey, &wnonce)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	if err != nil {
		log.Println("get note:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	enc := base64.StdEncoding.EncodeToString
	writeJSON(w, http.StatusOK, api.NoteResponse{
		NoteID:     id,
		Filename:   filename,
		Ciphertext: enc(ciphertext),
		Nonce:      enc(nonce),
		WrappedKey: enc(wrappedKey),
		WrapNonce:  enc(wnonce),
	})
}

// DELETE /notes/{id}: xóa ghi chú; các share liên quan bị xóa theo (ON DELETE CASCADE).
func (s *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	id := r.PathValue("id")

	res, err := s.db.Exec(`DELETE FROM notes WHERE id = ? AND owner_id = ?`, id, userID)
	if err != nil {
		log.Println("delete note:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
