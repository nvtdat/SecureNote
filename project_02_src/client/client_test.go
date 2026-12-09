package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateUsername(t *testing.T) {
	cases := []struct {
		in   string
		okay bool
	}{
		{"abc", true},
		{"a.b_c", true},
		{strings.Repeat("a", 32), true},
		{"ab", false},
		{strings.Repeat("a", 33), false},
		{"a b", false},
		{"a/b", false},
		{"a@b", false},
		{"nguyễn", false},
		{"emoji😀", false},
		{"", false},
	}
	for _, c := range cases {
		got := validateUsername(c.in) == ""
		if got != c.okay {
			t.Errorf("validateUsername(%q) hop le = %v, mong doi %v", c.in, got, c.okay)
		}
	}
}

func TestNormalizeUsername(t *testing.T) {
	if got := normalizeUsername("  BoB  "); got != "bob" {
		t.Errorf("got %q, want %q", got, "bob")
	}
}

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		name string
		pass string
		user string
		okay bool
	}{
		{"8 ky tu", "12345678", "alice", true},
		{"64 ky tu", strings.Repeat("x", 64), "alice", true},
		{"8 ky tu nhieu byte", strings.Repeat("\u00e9", 8), "alice", true},
		{"7 ky tu", "1234567", "alice", false},
		{"65 ky tu", strings.Repeat("x", 65), "alice", false},
		{"7 ky tu nhieu byte", strings.Repeat("\u00e9", 7), "alice", false},
		{"co khoang trang", "mat khau 123", "alice", false},
		{"co tab", "matkhau\t123", "alice", false},
		{"trung username", "alicealice", "alicealice", false},
		{"trung username khac hoa thuong", "AliceAlice", "alicealice", false},
	}
	for _, c := range cases {
		got := validatePassword(c.pass, c.user) == ""
		if got != c.okay {
			t.Errorf("%s: hop le = %v, mong doi %v", c.name, got, c.okay)
		}
	}
}

// fakeServer dựng server giả và trỏ SN_SERVER tới nó.
func fakeServer(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	t.Setenv("SN_SERVER", ts.URL)
}

func TestLoginSuccess(t *testing.T) {
	salt := base64.StdEncoding.EncodeToString(make([]byte, 16))
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/login" {
			t.Errorf("request bat ngo: %s %s", r.Method, r.URL.Path)
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["username"] != "alice" || body["password"] != "matkhau12345" {
			t.Errorf("body sai: %v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"token": "tok123", "expires_at": exp, "kdf_salt": salt,
		})
	})

	s, err := Login("alice", "matkhau12345")
	if err != nil {
		t.Fatal(err)
	}
	if s.Token != "tok123" || s.Username != "alice" || s.KDFSalt != salt {
		t.Errorf("session sai: %+v", s)
	}
}

func TestLoginBadCredentials(t *testing.T) {
	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid credentials"}`))
	})

	_, err := Login("alice", "saimatkhau1")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized {
		t.Fatalf("mong doi APIError 401, nhan duoc %v", err)
	}
}

func TestLoginRejectsBadKDFSalt(t *testing.T) {
	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"token":      "tok",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"kdf_salt":   base64.StdEncoding.EncodeToString([]byte("ngan")),
		})
	})
	if _, err := Login("alice", "matkhau12345"); err == nil {
		t.Fatal("kdf_salt khong du 16 byte phai bi tu choi")
	}
}

func TestRegisterConflict(t *testing.T) {
	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"error":"username already exists"}`))
	})
	err := Register("alice", "matkhau12345")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusConflict {
		t.Fatalf("mong doi APIError 409, nhan duoc %v", err)
	}
}

func TestServerUnreachable(t *testing.T) {
	t.Setenv("SN_SERVER", "http://127.0.0.1:1") // cổng không có ai nghe
	if err := Register("alice", "matkhau12345"); err == nil {
		t.Fatal("phai bao loi khi khong ket noi duoc server")
	}
}

func TestSessionRoundTrip(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir())

	if _, err := LoadSession(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("chua co session phai tra ErrNotLoggedIn, nhan duoc %v", err)
	}

	want := &Session{
		Username:  "alice",
		Token:     "tok",
		ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		KDFSalt:   "c2FsdA==",
	}
	if err := SaveSession(want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession()
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != want.Username || got.Token != want.Token ||
		!got.ExpiresAt.Equal(want.ExpiresAt) || got.KDFSalt != want.KDFSalt {
		t.Errorf("got %+v, want %+v", got, want)
	}

	if runtime.GOOS != "windows" {
		p, _ := sessionPath()
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("quyen file session la %v, mong doi 0600", info.Mode().Perm())
		}
	}

	if err := ClearSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("sau logout phai tra ErrNotLoggedIn, nhan duoc %v", err)
	}
	// Logout khi chưa có session không được báo lỗi.
	if err := ClearSession(); err != nil {
		t.Errorf("ClearSession lan hai: %v", err)
	}
}

func TestDoAuthedSendsBearerToken(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir())
	SaveSession(&Session{Username: "alice", Token: "tok123", ExpiresAt: time.Now().Add(time.Hour)})

	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer tok123" {
			t.Errorf("Authorization = %q", got)
		}
		w.Write([]byte(`{}`))
	})
	if err := doAuthed("GET", "/me", nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDoAuthedExpiredSession(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir())
	SaveSession(&Session{Username: "alice", Token: "tok", ExpiresAt: time.Now().Add(-time.Minute)})

	if err := doAuthed("GET", "/me", nil, nil); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("mong doi ErrSessionExpired, nhan duoc %v", err)
	}
	if _, err := LoadSession(); !errors.Is(err, ErrNotLoggedIn) {
		t.Error("session het han phai bi xoa")
	}
}

func TestDoAuthedServerRejectsToken(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir())
	SaveSession(&Session{Username: "alice", Token: "tok", ExpiresAt: time.Now().Add(time.Hour)})

	fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"missing or invalid token"}`))
	})
	if err := doAuthed("GET", "/me", nil, nil); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("mong doi ErrSessionExpired, nhan duoc %v", err)
	}
	if _, err := LoadSession(); !errors.Is(err, ErrNotLoggedIn) {
		t.Error("server tu choi token thi session phai bi xoa")
	}
}

func TestDoAuthedNotLoggedIn(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir())
	if err := doAuthed("GET", "/me", nil, nil); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("mong doi ErrNotLoggedIn, nhan duoc %v", err)
	}
}
