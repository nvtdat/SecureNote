package main

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Các quy tắc này phải khớp với server/auth.go. Server vẫn kiểm tra lại,
// client kiểm tra trước chỉ để báo lỗi nhanh.
const (
	usernameMin = 3
	usernameMax = 32
	passwordMin = 8
	passwordMax = 64
)

var usernameRe = regexp.MustCompile(`^[a-z0-9_.]+$`)

// normalizeUsername cắt khoảng trắng đầu/cuối và chuyển về chữ thường.
func normalizeUsername(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// validateUsername nhận username ĐÃ chuẩn hóa. Trả về chuỗi rỗng nếu hợp lệ.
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

// validatePassword trả về chuỗi rỗng nếu hợp lệ. Đếm theo ký tự (rune), không đếm byte.
func validatePassword(p, username string) string {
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
