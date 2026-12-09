package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"securenote/api"
)

var testSecret = []byte("test-secret-chi-dung-cho-test-0123456789")

// newTestServer dựng server thật (handler thật) với SQLite tạm trong thư mục tạm.
func newTestServer(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	t.Chdir(t.TempDir())

	db, err := OpenDB("test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	s := &Server{cfg: &Config{JWTSecret: testSecret}, db: db}
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	return ts, s
}

// call gửi request; body có thể là nil, string (gửi nguyên văn) hoặc đối tượng (mã hóa JSON).
func call(t *testing.T, ts *httptest.Server, method, path string, body any, token string) (int, []byte) {
	t.Helper()

	var data []byte
	switch v := body.(type) {
	case nil:
	case string:
		data = []byte(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		data = b
	}

	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

func creds(user, pass string) map[string]string {
	return map[string]string{"username": user, "password": pass}
}

func mustRegister(t *testing.T, ts *httptest.Server, user, pass string) {
	t.Helper()
	code, body := call(t, ts, "POST", "/register", creds(user, pass), "")
	if code != http.StatusCreated {
		t.Fatalf("register %q: got %d, body %s", user, code, body)
	}
}

func mustLogin(t *testing.T, ts *httptest.Server, user, pass string) api.LoginResponse {
	t.Helper()
	code, body := call(t, ts, "POST", "/login", creds(user, pass), "")
	if code != http.StatusOK {
		t.Fatalf("login %q: got %d, body %s", user, code, body)
	}
	var res api.LoginResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// ---------------------------------------------------------------- /register

func TestRegister(t *testing.T) {
	ts, _ := newTestServer(t)

	cases := []struct {
		name string
		user string
		pass string
		want int
	}{
		// hợp lệ
		{"hop le", "alice", "matkhau12345", 201},
		{"username viet hoa", "BOB", "matkhau12345", 201},
		{"username 3 ky tu (bien duoi)", "abc", "matkhau12345", 201},
		{"username 32 ky tu (bien tren)", strings.Repeat("a", 32), "matkhau12345", 201},
		{"password 8 ky tu toan ky hieu", "sym1", "!!!!!!!!", 201},
		{"password 64 ky tu (bien tren)", "max64", strings.Repeat("x", 64), 201},
		{"password 8 ky tu nhieu byte (dem theo ky tu)", "utf8ok", strings.Repeat("\u00e9", 8), 201},
		{"username co dau cham va gach duoi", "a.b_c", "matkhau12345", 201},

		// username sai
		{"username 2 ky tu", "ab", "matkhau12345", 400},
		{"username 33 ky tu", strings.Repeat("a", 33), "matkhau12345", 400},
		{"username co khoang trang", "a b c", "matkhau12345", 400},
		{"username rong", "", "matkhau12345", 400},
		{"username co dau gach cheo", "a/b", "matkhau12345", 400},
		{"username co emoji", "emoji😀", "matkhau12345", 400},
		{"username co chu co dau", "nguyễn", "matkhau12345", 400},
		{"username co @", "a@b", "matkhau12345", 400},

		// password sai
		{"password 7 ky tu", "p7", "1234567", 400},
		{"password 65 ky tu", "p65", strings.Repeat("x", 65), 400},
		{"password co khoang trang", "psp", "mat khau 123", 400},
		{"password rong", "pempty", "", 400},
		{"password giong username", "samename", "samename", 400},
		{"password giong username (khac hoa thuong)", "SameName2", "samename2", 400},
		{"password 7 ky tu nhieu byte (khong dem byte)", "utf8bad", strings.Repeat("\u00e9", 7), 400},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := call(t, ts, "POST", "/register", creds(c.user, c.pass), "")
			if code != c.want {
				t.Fatalf("got %d, want %d, body %s", code, c.want, body)
			}
			if c.want >= 400 && !strings.Contains(string(body), `"error"`) {
				t.Errorf("loi phai tra ve dang {\"error\": ...}, nhan duoc %s", body)
			}
		})
	}

	t.Run("body khong phai JSON", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/register", "khong phai json", "")
		if code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", code)
		}
	})
}

func TestRegisterDuplicate(t *testing.T) {
	ts, _ := newTestServer(t)
	mustRegister(t, ts, "dave", "matkhau12345")

	for _, name := range []string{"dave", "DAVE", "Dave", "  dave  "} {
		code, body := call(t, ts, "POST", "/register", creds(name, "matkhau12345"), "")
		if code != http.StatusConflict {
			t.Errorf("username %q: got %d, want 409, body %s", name, code, body)
		}
	}
}

// ---------------------------------------------------------------- /login

func TestLogin(t *testing.T) {
	ts, _ := newTestServer(t)
	mustRegister(t, ts, "carol", "matkhau12345")

	t.Run("sai mat khau", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", creds("carol", "sai-mat-khau-1"), "")
		if code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", code)
		}
	})
	t.Run("username khong ton tai", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", creds("khongtontai", "matkhau12345"), "")
		if code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", code)
		}
	})
	t.Run("thieu mat khau", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", creds("carol", ""), "")
		if code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", code)
		}
	})
	t.Run("thieu username", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", creds("", "matkhau12345"), "")
		if code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", code)
		}
	})
	t.Run("mat khau qua dai", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", creds("carol", strings.Repeat("x", 65)), "")
		if code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", code)
		}
	})
	t.Run("body khong phai JSON", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/login", "abc", "")
		if code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", code)
		}
	})

	t.Run("sai mat khau va username khong ton tai tra loi giong het nhau", func(t *testing.T) {
		c1, b1 := call(t, ts, "POST", "/login", creds("carol", "sai-mat-khau-1"), "")
		c2, b2 := call(t, ts, "POST", "/login", creds("khongtontai", "matkhau12345"), "")
		if c1 != c2 || !bytes.Equal(b1, b2) {
			t.Fatalf("khac nhau: (%d %s) va (%d %s)", c1, b1, c2, b2)
		}
	})

	t.Run("dang nhap dung", func(t *testing.T) {
		res := mustLogin(t, ts, "CAROL", "matkhau12345") // viet hoa van vao duoc

		if res.Token == "" {
			t.Error("thieu token")
		}
		exp, err := time.Parse(time.RFC3339, res.ExpiresAt)
		if err != nil {
			t.Fatalf("expires_at sai dinh dang: %v", err)
		}
		if !exp.After(time.Now()) || exp.After(time.Now().Add(jwtTTL+time.Minute)) {
			t.Errorf("expires_at bat thuong: %v", exp)
		}
		salt, err := base64.StdEncoding.DecodeString(res.KDFSalt)
		if err != nil || len(salt) != 16 {
			t.Errorf("kdf_salt phai la base64 cua 16 byte, nhan duoc %q", res.KDFSalt)
		}
	})
}

// client cần kdf_salt ổn định để dẫn xuất lại cùng một khóa bọc ở mỗi lần đăng nhập.
func TestKDFSaltStablePerUser(t *testing.T) {
	ts, _ := newTestServer(t)
	mustRegister(t, ts, "erin", "matkhau12345")
	mustRegister(t, ts, "frank", "matkhau12345")

	a1 := mustLogin(t, ts, "erin", "matkhau12345")
	a2 := mustLogin(t, ts, "erin", "matkhau12345")
	b := mustLogin(t, ts, "frank", "matkhau12345")

	if a1.KDFSalt != a2.KDFSalt {
		t.Error("kdf_salt cua cung mot user phai khong doi giua cac lan dang nhap")
	}
	if a1.KDFSalt == b.KDFSalt {
		t.Error("hai user khac nhau phai co kdf_salt khac nhau")
	}
}

// ---------------------------------------------------------------- middleware

func signTestToken(t *testing.T, method jwt.SigningMethod, key any, sub string, exp time.Time) string {
	t.Helper()
	claims := jwt.RegisteredClaims{
		Subject:   sub,
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
		ExpiresAt: jwt.NewNumericDate(exp),
	}
	tok, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestMiddleware(t *testing.T) {
	ts, s := newTestServer(t)
	mustRegister(t, ts, "gina", "matkhau12345")
	good := mustLogin(t, ts, "gina", "matkhau12345").Token

	var userID string
	if err := s.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "gina").Scan(&userID); err != nil {
		t.Fatal(err)
	}

	tampered := good[:len(good)-3] + "xxx"
	wrongSecret := signTestToken(t, jwt.SigningMethodHS256, []byte("secret-khac"), userID, time.Now().Add(time.Hour))
	expired := signTestToken(t, jwt.SigningMethodHS256, testSecret, userID, time.Now().Add(-time.Minute))
	algNone := signTestToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, userID, time.Now().Add(time.Hour))

	bad := []struct {
		name  string
		token string
	}{
		{"khong co token", ""},
		{"token bia", "abc"},
		{"token bi sua chu ky", tampered},
		{"token ky bang secret khac", wrongSecret},
		{"token da het han", expired},
		{"token alg=none", algNone},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			code, _ := call(t, ts, "GET", "/me", nil, c.token)
			if code != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401", code)
			}
		})
	}

	t.Run("token dung", func(t *testing.T) {
		code, body := call(t, ts, "GET", "/me", nil, good)
		if code != http.StatusOK {
			t.Fatalf("got %d, want 200, body %s", code, body)
		}
		var out map[string]string
		if err := json.Unmarshal(body, &out); err != nil || out["username"] != "gina" {
			t.Fatalf("username sai: %s", body)
		}
	})
}

// ---------------------------------------------------------------- lưu trữ mật khẩu

func TestPasswordIsHashedAndSalted(t *testing.T) {
	ts, s := newTestServer(t)
	const pw = "cungmotmatkhau99"
	mustRegister(t, ts, "hank", pw)
	mustRegister(t, ts, "ivy", pw)

	type row struct{ hash, salt, kdfSalt []byte }
	get := func(user string) row {
		var r row
		err := s.db.QueryRow(
			`SELECT password_hash, salt, kdf_salt FROM users WHERE username = ?`, user,
		).Scan(&r.hash, &r.salt, &r.kdfSalt)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	h, i := get("hank"), get("ivy")

	for name, r := range map[string]row{"hank": h, "ivy": i} {
		if bytes.Contains(r.hash, []byte(pw)) || bytes.Contains(r.salt, []byte(pw)) {
			t.Errorf("%s: mat khau dang ro xuat hien trong DB", name)
		}
		if len(r.hash) != argonKeyLen {
			t.Errorf("%s: do dai hash %d, mong doi %d", name, len(r.hash), argonKeyLen)
		}
		if bytes.Equal(r.salt, r.kdfSalt) {
			t.Errorf("%s: salt bam mat khau va kdf_salt khong duoc trung nhau", name)
		}
	}
	if bytes.Equal(h.salt, i.salt) {
		t.Error("hai user phai co salt khac nhau")
	}
	if bytes.Equal(h.hash, i.hash) {
		t.Error("cung mat khau nhung khac salt thi hash phai khac nhau")
	}
}

// ---------------------------------------------------------------- ID

// ID dùng trong URL (note_id, share_id sau này) không được chứa ký tự làm vỡ đường dẫn.
func TestNewIDURLSafe(t *testing.T) {
	for i := 0; i < 1000; i++ {
		id, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(id, "+/=") {
			t.Fatalf("id khong an toan cho URL: %q", id)
		}
	}
}
