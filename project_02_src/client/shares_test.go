package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- server giả cho share

type shareRec struct {
	noteID      string
	expires     time.Time
	max         int
	count       int
	revoked     bool
	requireAuth bool
	e2ee        bool
}

// shareStore thực thi các quy tắc của API.md mục 8, 9, 10 để test client.
type shareStore struct {
	mu          sync.Mutex
	fb          *fakeBackend
	shares      map[string]*shareRec
	seen        []string // mọi request tới route share: "METHOD uri body"
	auth        []string // "tag|Authorization" cho mỗi GET /s/{id}
	accessCalls int
	n           int
}

func (ss *shareStore) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func (ss *shareStore) mount(mux *http.ServeMux, tag string) {
	errBody := func(msg string) map[string]string { return map[string]string{"error": msg} }

	mux.HandleFunc("POST /notes/{id}/shares", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ss.mu.Lock()
		defer ss.mu.Unlock()
		ss.seen = append(ss.seen, "POST "+r.URL.String()+" "+string(raw))

		if r.Header.Get("Authorization") != "Bearer tok" {
			ss.reply(w, 401, errBody("missing or invalid token"))
			return
		}
		ss.fb.mu.Lock()
		_, ok := ss.fb.notes[r.PathValue("id")]
		ss.fb.mu.Unlock()
		if !ok {
			ss.reply(w, 404, errBody("note not found"))
			return
		}
		// Từ chối mọi trường lạ: nếu client lỡ gửi khóa lên server thì test sẽ thất bại.
		var req struct {
			ExpiresAt   string `json:"expires_at"`
			MaxAccess   int    `json:"max_access"`
			RequireAuth bool   `json:"require_auth"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			ss.reply(w, 400, errBody("invalid json"))
			return
		}
		exp, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil || !exp.After(time.Now()) || exp.After(time.Now().Add(30*24*time.Hour)) {
			ss.reply(w, 400, errBody("invalid expires_at"))
			return
		}
		ss.n++
		id := fmt.Sprintf("shr%d", ss.n)
		ss.shares[id] = &shareRec{
			noteID: r.PathValue("id"), expires: exp,
			max: req.MaxAccess, requireAuth: req.RequireAuth,
		}
		ss.reply(w, 201, map[string]string{"share_id": id, "expires_at": exp.Format(time.RFC3339)})
	})

	mux.HandleFunc("GET /s/{id}", func(w http.ResponseWriter, r *http.Request) {
		ss.mu.Lock()
		defer ss.mu.Unlock()
		ss.seen = append(ss.seen, "GET "+r.URL.String())
		ss.auth = append(ss.auth, tag+"|"+r.Header.Get("Authorization"))
		ss.accessCalls++

		sh, ok := ss.shares[r.PathValue("id")]
		if !ok {
			ss.reply(w, 404, errBody("share not found"))
			return
		}
		if sh.revoked || time.Now().After(sh.expires) || (sh.max > 0 && sh.count >= sh.max) {
			ss.reply(w, 410, errBody("share expired or revoked"))
			return
		}
		if sh.requireAuth && r.Header.Get("Authorization") != "Bearer tok" {
			ss.reply(w, 401, errBody("login required"))
			return
		}
		ss.fb.mu.Lock()
		n, ok := ss.fb.notes[sh.noteID]
		ss.fb.mu.Unlock()
		if !ok {
			ss.reply(w, 404, errBody("share not found"))
			return
		}
		sh.count++
		out := map[string]string{"filename": n.Filename, "ciphertext": n.Ciphertext, "nonce": n.Nonce}
		if sh.e2ee {
			out["recipient_wrapped_key"] = "AAAA"
			out["ephemeral_public_key"] = "AAAA"
		}
		ss.reply(w, 200, out)
	})

	mux.HandleFunc("DELETE /shares/{id}", func(w http.ResponseWriter, r *http.Request) {
		ss.mu.Lock()
		defer ss.mu.Unlock()
		ss.seen = append(ss.seen, "DELETE "+r.URL.String())
		if r.Header.Get("Authorization") != "Bearer tok" {
			ss.reply(w, 401, errBody("missing or invalid token"))
			return
		}
		sh, ok := ss.shares[r.PathValue("id")]
		if !ok {
			ss.reply(w, 404, errBody("share not found"))
			return
		}
		sh.revoked = true
		w.WriteHeader(http.StatusNoContent)
	})
}

func newShareBackend(t *testing.T, password string) (*fakeBackend, *shareStore) {
	t.Helper()
	fb := newFakeBackend(t, password)
	ss := &shareStore{fb: fb, shares: map[string]*shareRec{}}
	ss.mount(fb.mux, "main")
	return fb, ss
}

// ---------------------------------------------------------------- tiện ích

const pw = "matkhau12345"

// uploadNote tải một ghi chú lên và trả về note_id.
func uploadNote(t *testing.T, fb *fakeBackend, name string, data []byte) string {
	t.Helper()
	typePasswords(t, pw)
	if err := cmdUpload([]string{writeTemp(t, name, data)}); err != nil {
		t.Fatal(err)
	}
	return fb.order[len(fb.order)-1]
}

// shareNote chạy `share` và trả về link in ra.
func shareNote(t *testing.T, out *bytes.Buffer, args ...string) string {
	t.Helper()
	out.Reset()
	typePasswords(t, pw)
	if err := cmdShare(args); err != nil {
		t.Fatal(err)
	}
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "http") {
			return f
		}
	}
	t.Fatalf("khong thay link trong output: %q", out.String())
	return ""
}

func linkParts(t *testing.T, link string) (idPart, key string) {
	t.Helper()
	i := strings.Index(link, "#")
	if i < 0 {
		t.Fatalf("link khong co '#': %q", link)
	}
	return link[:i], link[i+1:]
}

func tokenless(t *testing.T) {
	t.Helper()
	if err := ClearSession(); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- test

func TestShareThenOpenRoundTrip(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	plain := []byte("noi dung chia se bi mat 987654321")
	id := uploadNote(t, fb, "chiase.txt", plain)

	link := shareNote(t, out, "-t", "1h", id)

	if !strings.HasPrefix(link, "http://127.0.0.1:") || !strings.Contains(link, "/s/shr1#") {
		t.Fatalf("link sai dinh dang: %q", link)
	}
	_, key := linkParts(t, link)
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		t.Fatalf("khoa trong link phai la base64url cua 32 byte: %v, %d byte", err, len(raw))
	}
	if strings.ContainsAny(key, "+/=") {
		t.Errorf("khoa khong phai base64url (khong padding): %q", key)
	}

	// Khóa không bao giờ được gửi lên server, dưới bất kỳ dạng mã hóa nào.
	std := base64.StdEncoding.EncodeToString(raw)
	for _, s := range ss.seen {
		if strings.Contains(s, key) || strings.Contains(s, std) {
			t.Fatalf("server nhin thay khoa: %q", s)
		}
	}

	// Mở link: không được hỏi mật khẩu.
	typePasswords(t)
	dest := filepath.Join(t.TempDir(), "nhan-duoc.txt")
	if err := cmdOpen([]string{"-o", dest, link}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, plain) {
		t.Errorf("noi dung mo tu link %q khac ban goc %q", got, plain)
	}
	// Khóa cũng không nằm trong URL của request mở link (fragment không được gửi).
	for _, s := range ss.seen {
		if strings.Contains(s, key) {
			t.Fatalf("khoa bi gui trong request: %q", s)
		}
	}
}

func TestShareWrongPasswordCreatesNothing(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("x"))

	out.Reset()
	typePasswords(t, "mat-khau-sai-1")
	err := cmdShare([]string{id})
	mustErrContain(t, err, "wrong password")
	if len(ss.shares) != 0 {
		t.Error("sai mat khau thi khong duoc tao share")
	}
}

func TestShareRejectsBadFlagsWithoutNetwork(t *testing.T) {
	_, ss := newShareBackend(t, pw)
	captureOut(t)
	typePasswords(t) // không được hỏi mật khẩu

	cases := [][]string{
		{"-t", "abc", "note1"},
		{"-t", "0s", "note1"},
		{"-t", "-5m", "note1"},
		{"-t", "31d", "note1"},
		{"-t", "0d", "note1"},
		{"-n", "-1", "note1"},
		{"-base", "ftp://x", "note1"},
		{"-base", "khong-phai-url", "note1"},
		{},
		{"a", "b"},
	}
	for _, args := range cases {
		if err := cmdShare(args); err == nil {
			t.Errorf("share %v phai bao loi", args)
		}
	}
	if len(ss.seen) != 0 {
		t.Errorf("tham so sai khong duoc gui request: %v", ss.seen)
	}
}

func TestShareMissingNote(t *testing.T) {
	newShareBackend(t, pw)
	captureOut(t)
	typePasswords(t) // 404 thì không hỏi mật khẩu
	mustErrContain(t, cmdShare([]string{"khong-co"}), "note not found")
}

func TestShareBaseOption(t *testing.T) {
	fb, _ := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("x"))

	link := shareNote(t, out, "-base", "http://192.168.1.5:9090/", id)
	if !strings.HasPrefix(link, "http://192.168.1.5:9090/s/shr1#") {
		t.Errorf("link khong dung -base: %q", link)
	}
}

func TestOpenExpiredLink(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("noi dung"))
	link := shareNote(t, out, "-t", "1h", id)

	ss.mu.Lock()
	ss.shares["shr1"].expires = time.Now().Add(-time.Minute) // giả lập đã hết hạn
	ss.mu.Unlock()

	dest := filepath.Join(t.TempDir(), "out.txt")
	typePasswords(t)
	mustErrContain(t, cmdOpen([]string{"-o", dest, link}), "expired")
	if _, err := os.Stat(dest); err == nil {
		t.Error("link het han thi khong duoc ghi file")
	}
}

func TestOpenMaxAccess(t *testing.T) {
	fb, _ := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("chi doc mot lan"))
	link := shareNote(t, out, "-n", "1", id)

	typePasswords(t)
	if err := cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "1.txt"), link}); err != nil {
		t.Fatalf("lan 1 phai thanh cong: %v", err)
	}
	dest2 := filepath.Join(t.TempDir(), "2.txt")
	mustErrContain(t, cmdOpen([]string{"-o", dest2, link}), "access limit")
	if _, err := os.Stat(dest2); err == nil {
		t.Error("het luot thi khong duoc ghi file")
	}
}

func TestUnshareRevokesLink(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("noi dung"))
	link := shareNote(t, out, id)

	out.Reset()
	if err := cmdUnshare([]string{"shr1"}); err != nil {
		t.Fatal(err)
	}
	if !ss.shares["shr1"].revoked {
		t.Fatal("server chua nhan DELETE")
	}
	typePasswords(t)
	mustErrContain(t, cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "x"), link}), "revoked")
}

func TestUnshareAcceptsFullLinkButNeverSendsKey(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("x"))
	link := shareNote(t, out, id)
	_, key := linkParts(t, link)

	if err := cmdUnshare([]string{link}); err != nil {
		t.Fatal(err)
	}
	if !ss.shares["shr1"].revoked {
		t.Fatal("unshare bang link day du phai thu hoi share")
	}
	for _, s := range ss.seen {
		if strings.Contains(s, key) {
			t.Fatalf("unshare gui khoa len server: %q", s)
		}
	}
}

func TestUnshareErrors(t *testing.T) {
	newShareBackend(t, pw)
	captureOut(t)
	mustErrContain(t, cmdUnshare([]string{"khong-co"}), "share not found")
	if err := cmdUnshare(nil); err == nil {
		t.Error("thieu tham so phai bao loi")
	}
	if err := cmdUnshare([]string{"http://x/notes/abc"}); err == nil {
		t.Error("link khong phai /s/ phai bi tu choi")
	}

	tokenless(t)
	mustErrContain(t, cmdUnshare([]string{"shr1"}), "not logged in")
}

func TestOpenWithWrongKeyFails(t *testing.T) {
	fb, _ := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("noi dung"))
	link := shareNote(t, out, id)
	base, _ := linkParts(t, link)

	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	dest := filepath.Join(t.TempDir(), "out.txt")
	typePasswords(t)
	mustErrContain(t, cmdOpen([]string{"-o", dest, base + "#" + other}), "cannot decrypt")
	if _, err := os.Stat(dest); err == nil {
		t.Error("sai khoa thi khong duoc ghi file")
	}
}

func TestOpenDetectsTamperedData(t *testing.T) {
	fb, _ := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("noi dung that"))
	link := shareNote(t, out, id)

	fb.mu.Lock()
	n := *fb.notes[id]
	b, _ := base64.StdEncoding.DecodeString(n.Ciphertext)
	b[0] ^= 1
	n.Ciphertext = base64.StdEncoding.EncodeToString(b)
	fb.notes[id] = &n
	fb.mu.Unlock()

	typePasswords(t)
	dest := filepath.Join(t.TempDir(), "out.txt")
	mustErrContain(t, cmdOpen([]string{"-o", dest, link}), "cannot decrypt")
	if _, err := os.Stat(dest); err == nil {
		t.Error("du lieu bi sua thi khong duoc ghi file")
	}
}

func TestOpenRejectsMalformedLinksBeforeAnyRequest(t *testing.T) {
	_, ss := newShareBackend(t, pw)
	captureOut(t)
	typePasswords(t)

	goodKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	shortKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	links := []string{
		"",
		"khong-phai-link",
		"ftp://host/s/abc#" + goodKey,
		"http://127.0.0.1:1/s/abc",             // không có khóa
		"http://127.0.0.1:1/s/abc#",            // khóa rỗng
		"http://127.0.0.1:1/s/abc#!!!khong",    // không phải base64url
		"http://127.0.0.1:1/s/abc#" + shortKey, // sai độ dài
		"http://127.0.0.1:1/notes/abc#" + goodKey,
		"http://127.0.0.1:1/s/#" + goodKey,
		"http://127.0.0.1:1/s/a/b#" + goodKey,
	}
	for _, l := range links {
		if err := cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "x"), l}); err == nil {
			t.Errorf("link %q phai bi tu choi", l)
		}
	}
	if ss.accessCalls != 0 {
		t.Errorf("link sai dinh dang khong duoc ton luot truy cap, nhung server nhan %d request", ss.accessCalls)
	}
}

func TestOpenRequireAuth(t *testing.T) {
	fb, _ := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("chi nguoi dang nhap"))
	link := shareNote(t, out, "-auth", id)

	// Chưa đăng nhập -> bị yêu cầu đăng nhập.
	tokenless(t)
	typePasswords(t)
	mustErrContain(t, cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "a"), link}), "requires login")

	// Đăng nhập rồi thì mở được.
	if err := SaveSession(&Session{
		Username: "alice", Token: "tok",
		ExpiresAt: time.Now().Add(time.Hour), KDFSalt: fb.kdfSalt,
	}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "b")
	if err := cmdOpen([]string{"-o", dest, link}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "chi nguoi dang nhap" {
		t.Errorf("noi dung = %q", got)
	}
}

func TestOpenDoesNotSendTokenToOtherServer(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("noi dung"))
	link := shareNote(t, out, id)

	// Server thứ hai (khác cổng = khác origin) cùng phục vụ share này.
	mux2 := http.NewServeMux()
	ss.mount(mux2, "other")
	ts2 := httptest.NewServer(mux2)
	t.Cleanup(ts2.Close)

	_, key := linkParts(t, link)
	otherLink := ts2.URL + "/s/shr1#" + key

	typePasswords(t)
	if err := cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "a"), otherLink}); err != nil {
		t.Fatal(err)
	}
	if err := cmdOpen([]string{"-o", filepath.Join(t.TempDir(), "b"), link}); err != nil {
		t.Fatal(err)
	}

	var otherAuth, mainAuth string
	for _, a := range ss.auth {
		switch {
		case strings.HasPrefix(a, "other|"):
			otherAuth = strings.TrimPrefix(a, "other|")
		case strings.HasPrefix(a, "main|"):
			mainAuth = strings.TrimPrefix(a, "main|")
		}
	}
	if otherAuth != "" {
		t.Errorf("token bi gui cho server la: %q", otherAuth)
	}
	if mainAuth != "Bearer tok" {
		t.Errorf("link cua server dang cau hinh phai kem token, nhan duoc %q", mainAuth)
	}
}

func TestOpenRejectsE2EEShare(t *testing.T) {
	fb, ss := newShareBackend(t, pw)
	out := captureOut(t)
	id := uploadNote(t, fb, "a.txt", []byte("x"))
	link := shareNote(t, out, id)

	ss.mu.Lock()
	ss.shares["shr1"].e2ee = true
	ss.mu.Unlock()

	typePasswords(t)
	dest := filepath.Join(t.TempDir(), "x")
	mustErrContain(t, cmdOpen([]string{"-o", dest, link}), "end-to-end")
	if _, err := os.Stat(dest); err == nil {
		t.Error("khong duoc ghi file cho share E2EE")
	}
}

func TestOpenUnknownLink(t *testing.T) {
	_, _ = newShareBackend(t, pw)
	captureOut(t)
	typePasswords(t)
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	mustErrContain(t, cmdOpen([]string{os.Getenv("SN_SERVER") + "/s/khong-co#" + key}), "link not found")
}

func TestOpenServerDown(t *testing.T) {
	newShareBackend(t, pw)
	captureOut(t)
	typePasswords(t)
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	mustErrContain(t, cmdOpen([]string{"http://127.0.0.1:1/s/abc#" + key}), "cannot reach server")
}

func TestParseShareDuration(t *testing.T) {
	good := map[string]time.Duration{
		"1s": time.Second, "90s": 90 * time.Second, "30m": 30 * time.Minute,
		"2h": 2 * time.Hour, "1h30m": 90 * time.Minute, "1d": 24 * time.Hour,
		"7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, " 2H ": 2 * time.Hour,
	}
	for in, want := range good {
		got, err := parseShareDuration(in)
		if err != nil || got != want {
			t.Errorf("parseShareDuration(%q) = %v, %v; mong doi %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "abc", "0", "0s", "-5m", "0d", "31d", "-1d", "1.5d", "721h", "d", "99999999999d"} {
		if _, err := parseShareDuration(in); err == nil {
			t.Errorf("parseShareDuration(%q) phai bao loi", in)
		}
	}
}

func TestExpiryFor(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 500_000_000, time.UTC) // 10:00:00.5

	// Làm tròn lên: không bao giờ ngắn hơn yêu cầu.
	got := expiryFor(time.Second, now)
	if got.Before(now.Add(time.Second)) {
		t.Errorf("han %v ngan hon yeu cau (%v)", got, now.Add(time.Second))
	}
	if got.Nanosecond() != 0 {
		t.Errorf("han phai tron giay: %v", got)
	}
	if got.After(now.Add(time.Second + time.Second)) {
		t.Errorf("han %v dai hon can thiet", got)
	}

	// Không vượt giới hạn 30 ngày của server.
	max := expiryFor(30*24*time.Hour, now)
	if max.After(now.Add(30 * 24 * time.Hour)) {
		t.Errorf("han %v vuot 30 ngay", max)
	}
}

func TestShareIDFromArg(t *testing.T) {
	good := map[string]string{
		"abc":                        "abc",
		" abc ":                      "abc",
		"-abc_DEF":                   "-abc_DEF",
		"http://h:1/s/xyz":           "xyz",
		"http://h:1/s/xyz#somekey":   "xyz",
		"https://example.com/s/q-r_": "q-r_",
	}
	for in, want := range good {
		got, err := shareIDFromArg(in)
		if err != nil || got != want {
			t.Errorf("shareIDFromArg(%q) = %q, %v; mong doi %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "  ", "http://h/notes/x", "http://h/s/", "http://h/s/a/b"} {
		if _, err := shareIDFromArg(in); err == nil {
			t.Errorf("shareIDFromArg(%q) phai bao loi", in)
		}
	}
}
