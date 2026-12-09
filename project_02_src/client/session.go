package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

var (
	ErrNotLoggedIn    = errors.New("not logged in: run `client login <username>`")
	ErrSessionExpired = errors.New("session expired: please login again")
)

// Session là dữ liệu lưu sau khi đăng nhập. Không bao giờ lưu mật khẩu.
type Session struct {
	Username  string    `json:"username"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	KDFSalt   string    `json:"kdf_salt"` // base64, dùng cho bước bọc khóa sau này
}

// sessionPath: mặc định ~/.securenote/session.json, có thể đổi thư mục bằng SN_HOME (dùng cho test).
func sessionPath() (string, error) {
	dir := os.Getenv("SN_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".securenote")
	}
	return filepath.Join(dir, "session.json"), nil
}

// SaveSession ghi file với quyền 0600 (thư mục 0700). Trên Windows các quyền này
// gần như không có tác dụng, ghi chú điều đó vào báo cáo.
func SaveSession(s *Session) error {
	p, err := sessionPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	// Ghi ra file tạm rồi đổi tên để không bao giờ để lại file session ghi dở.
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func LoadSession() (*Session, error) {
	p, err := sessionPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotLoggedIn
	}
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil || s.Token == "" {
		return nil, ErrNotLoggedIn
	}
	return &s, nil
}

// ClearSession xóa file session; không báo lỗi nếu file không tồn tại.
func ClearSession() error {
	p, err := sessionPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
