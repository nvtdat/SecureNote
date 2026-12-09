package main

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"

	"securenote/api"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
	maxBodySize  = 1 << 20 // 1 MB cho request đăng ký/đăng nhập

	usernameMin = 3
	usernameMax = 32
	passwordMin = 8
	passwordMax = 64

	jwtTTL = 60 * time.Minute // thời hạn token, chốt lại sau khi họp
)

var usernameRe = regexp.MustCompile(`^[a-z0-9_.]+$`)
var dummySalt = make([]byte, saltLen)

// Hàm sinh chuỗi byte ngẫu nhiên với độ dài n, được sử dụng để tạo salt cho mật khẩu.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Hàm sinh ID mới, được sử dụng để tạo ID cho người dùng.
func newID() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Hàm băm mật khẩu với salt, sử dụng thuật toán Argon2id. Hàm này nhận vào mật khẩu và salt tạo từ randomByte, và trả về chuỗi byte đã được băm.
func hashPassword(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

// Hàm chuẩn hóa tên Username, loại bỏ khoảng trắng thừa và chuyển đổi thành chữ thường.
func normalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// validateUsername trả về chuỗi rỗng nếu hợp lệ, ngược lại là thông báo lỗi.
// Username phải được chuẩn hóa (chữ thường, đã cắt khoảng trắng) trước khi gọi hàm này.
func validateUsername(u string) string {
	n := utf8.RuneCountInString(u)
	if n < usernameMin || n > usernameMax {
		return "Username must be 3-32 characters"
	}
	if !usernameRe.MatchString(u) {
		return "Username may only contain a-z, 0-9, _ and ."
	}
	return ""
}

// Hàm kiểm tra mật khẩu có hợp lệ hay không, trả về chuỗi rỗng nếu hợp lệ, ngược lại là thông báo lỗi.
func validatePassword(p string, username string) string {
	n := utf8.RuneCountInString(p)
	if n < passwordMin || n > passwordMax {
		return "Password must be 8-64 characters"
	}
	if strings.IndexFunc(p, unicode.IsSpace) >= 0 {
		return "Password must not contain whitespace"
	}
	if strings.EqualFold(p, username) {
		return "Password must not be the same as username"
	}
	return ""
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

	var req api.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	username := normalizeUsername(req.Username)
	if msg := validateUsername(username); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if msg := validatePassword(req.Password, username); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	salt, err1 := randomBytes(saltLen)
	kdfSalt, err2 := randomBytes(saltLen)
	id, err3 := newID()
	if err1 != nil || err2 != nil || err3 != nil {
		log.Println("random error:", err1, err2, err3)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	hash := hashPassword(req.Password, salt)

	_, err := s.db.Exec(
		`INSERT INTO users (id, username, password_hash, salt, kdf_salt, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		id, username, hash, salt, kdfSalt, time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		log.Println("insert user:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, api.MessageResponse{Message: "registered"})
}

func (s *Server) signToken(userID string) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(jwtTTL)
	claims := jwt.RegisteredClaims{
		Subject:   userID,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(exp),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(s.cfg.JWTSecret)
	return signed, exp, err
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

	var req api.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	username := normalizeUsername(req.Username)
	// Chặn mật khẩu quá dài để không bị bắt băm dữ liệu khổng lồ.
	if username == "" || req.Password == "" || utf8.RuneCountInString(req.Password) > passwordMax {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	var (
		id      string
		storedH []byte
		salt    []byte
		kdfSalt []byte
	)
	err := s.db.QueryRow(
		`SELECT id, password_hash, salt, kdf_salt FROM users WHERE username = ?`,
		username,
	).Scan(&id, &storedH, &salt, &kdfSalt)

	if errors.Is(err, sql.ErrNoRows) {
		// Vẫn băm một lần để thời gian phản hồi giống trường hợp có user.
		hashPassword(req.Password, dummySalt)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		log.Println("query user:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	candidate := hashPassword(req.Password, salt)
	if subtle.ConstantTimeCompare(candidate, storedH) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token, exp, err := s.signToken(id)
	if err != nil {
		log.Println("sign token:", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, api.LoginResponse{
		Token:     token,
		ExpiresAt: exp.Format(time.RFC3339),
		KDFSalt:   base64.StdEncoding.EncodeToString(kdfSalt),
	})
}

// handleMe là route tạm để kiểm tra middleware. Xóa hoặc thêm vào API.md sau.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	var username string
	err := s.db.QueryRow(`SELECT username FROM users WHERE id = ?`, userID).Scan(&username)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"username": username})
}
