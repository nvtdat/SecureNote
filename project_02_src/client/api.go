package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"securenote/api"
)

const defaultServer = "http://localhost:8080"

// Timeout rộng hơn một chút vì upload/download có thể lên tới ~14 MB.
var httpClient = &http.Client{Timeout: 60 * time.Second}

// serverURL lấy địa chỉ server từ biến môi trường SN_SERVER.
func serverURL() string {
	s := os.Getenv("SN_SERVER")
	if s == "" {
		s = defaultServer
	}
	return strings.TrimRight(s, "/")
}

// APIError là lỗi do server trả về (mã khác 2xx).
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server returned %d: %s", e.Status, e.Message)
}

// doJSON gửi request tới server đã cấu hình (SN_SERVER).
func doJSON(method, path, token string, in, out any) error {
	return doJSONTo(serverURL(), method, path, token, in, out)
}

// doJSONTo gửi một request JSON tới base cho trước (dùng khi mở link trỏ tới server khác).
// token rỗng nghĩa là không gắn header Authorization.
func doJSONTo(base, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach server %s: %w", base, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		msg := e.Error
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Message: msg}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Register gọi POST /register.
func Register(username, password string) error {
	return doJSON("POST", "/register", "", api.RegisterRequest{
		Username: username,
		Password: password,
	}, nil)
}

// Login gọi POST /login và trả về Session (chưa lưu ra file).
func Login(username, password string) (*Session, error) {
	var res api.LoginResponse
	err := doJSON("POST", "/login", "", api.LoginRequest{
		Username: username,
		Password: password,
	}, &res)
	if err != nil {
		return nil, err
	}

	exp, err := time.Parse(time.RFC3339, res.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("bad expires_at from server: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(res.KDFSalt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("bad kdf_salt from server")
	}
	if res.Token == "" {
		return nil, errors.New("server returned an empty token")
	}
	return &Session{
		Username:  username,
		Token:     res.Token,
		ExpiresAt: exp,
		KDFSalt:   res.KDFSalt,
	}, nil
}

// activeSession đọc session và kiểm tra còn hạn; hết hạn thì xóa file session.
func activeSession() (*Session, error) {
	s, err := LoadSession()
	if err != nil {
		return nil, err
	}
	if time.Now().After(s.ExpiresAt) {
		_ = ClearSession()
		return nil, ErrSessionExpired
	}
	return s, nil
}

// doAuthed là hàm dùng chung cho các lệnh cần đăng nhập (upload, list, share...):
// đọc token, gắn header Bearer, và nếu token hết hạn/bị từ chối (401) thì xóa session.
func doAuthed(method, path string, in, out any) error {
	s, err := activeSession()
	if err != nil {
		return err
	}
	err = doJSON(method, path, s.Token, in, out)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		_ = ClearSession()
		return ErrSessionExpired
	}
	return err
}
