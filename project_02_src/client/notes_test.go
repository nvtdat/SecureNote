package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"securenote/api"
	"securenote/crypto"
)

// ---------------------------------------------------------------- server giả

// fakeBackend mô phỏng đủ API của server để test toàn bộ luồng ở client:
// /login (có kiểm tra mật khẩu) và 4 endpoint /notes.
type fakeBackend struct {
	mu         sync.Mutex
	mux        *http.ServeMux // test khác có thể gắn thêm route
	password   string
	kdfSalt    string
	notes      map[string]*api.NoteResponse
	order      []string
	uploads    []api.NoteUploadRequest
	loginCalls int
}

func newFakeBackend(t *testing.T, password string) *fakeBackend {
	t.Helper()
	fb := &fakeBackend{
		password: password,
		kdfSalt:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16)),
		notes:    map[string]*api.NoteResponse{},
	}

	mux := http.NewServeMux()
	fb.mux = mux
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, `{"error":"missing or invalid token"}`, http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		fb.loginCalls++
		var req api.LoginRequest
		json.NewDecoder(r.Body).Decode(&req)
		if req.Password != fb.password {
			reply(w, 401, map[string]string{"error": "invalid credentials"})
			return
		}
		reply(w, 200, api.LoginResponse{
			Token:     "tok",
			ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			KDFSalt:   fb.kdfSalt,
		})
	})
	mux.HandleFunc("POST /notes", authed(func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		var req api.NoteUploadRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			reply(w, 400, map[string]string{"error": "invalid json"})
			return
		}
		fb.uploads = append(fb.uploads, req)
		id := fmt.Sprintf("note%d", len(fb.uploads))
		fb.notes[id] = &api.NoteResponse{
			NoteID: id, Filename: req.Filename, Ciphertext: req.Ciphertext,
			Nonce: req.Nonce, WrappedKey: req.WrappedKey, WrapNonce: req.WrapNonce,
		}
		fb.order = append(fb.order, id)
		reply(w, 201, api.NoteUploadResponse{NoteID: id})
	}))
	mux.HandleFunc("GET /notes", authed(func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		list := []api.NoteSummary{}
		for _, id := range fb.order {
			n, ok := fb.notes[id]
			if !ok {
				continue
			}
			ct, _ := base64.StdEncoding.DecodeString(n.Ciphertext)
			list = append(list, api.NoteSummary{
				NoteID: id, Filename: n.Filename, Size: int64(len(ct)),
				CreatedAt: "2026-12-09T08:00:00Z",
			})
		}
		reply(w, 200, api.NoteListResponse{Notes: list})
	}))
	mux.HandleFunc("GET /notes/{id}", authed(func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		n, ok := fb.notes[r.PathValue("id")]
		if !ok {
			reply(w, 404, map[string]string{"error": "note not found"})
			return
		}
		reply(w, 200, n)
	}))
	mux.HandleFunc("DELETE /notes/{id}", authed(func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		id := r.PathValue("id")
		if _, ok := fb.notes[id]; !ok {
			reply(w, 404, map[string]string{"error": "note not found"})
			return
		}
		delete(fb.notes, id)
		w.WriteHeader(http.StatusNoContent)
	}))

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	t.Setenv("SN_SERVER", ts.URL)
	t.Setenv("SN_HOME", t.TempDir())

	// Session đã đăng nhập sẵn.
	if err := SaveSession(&Session{
		Username: "alice", Token: "tok",
		ExpiresAt: time.Now().Add(time.Hour), KDFSalt: fb.kdfSalt,
	}); err != nil {
		t.Fatal(err)
	}
	return fb
}

// ---------------------------------------------------------------- tiện ích test

// typePasswords thay hàm nhập mật khẩu bằng danh sách mật khẩu cho trước (theo thứ tự gọi).
func typePasswords(t *testing.T, pws ...string) {
	t.Helper()
	old := readPassword
	i := 0
	readPassword = func(string) (string, error) {
		if i >= len(pws) {
			t.Fatalf("chuong trinh doi nhap mat khau lan thu %d nhung test chi cho %d", i+1, len(pws))
		}
		i++
		return pws[i-1], nil
	}
	t.Cleanup(func() { readPassword = old })
}

// typeStdin giả lập người dùng gõ vào stdin (cho câu hỏi xác nhận).
func typeStdin(t *testing.T, s string) {
	t.Helper()
	old := stdin
	stdin = bufio.NewReader(strings.NewReader(s))
	t.Cleanup(func() { stdin = old })
}

// captureOut bắt output của các lệnh.
func captureOut(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := stdout
	stdout = buf
	t.Cleanup(func() { stdout = old })
	return buf
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustErrContain(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("mong doi loi chua %q, nhung khong co loi", sub)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Fatalf("loi %q khong chua %q", err.Error(), sub)
	}
}

// ---------------------------------------------------------------- test

func TestUploadDownloadRoundTrip(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	out := captureOut(t)
	plain := []byte("noi dung rat bi mat: so tai khoan 123456789")
	src := writeTemp(t, "ghichu.txt", plain)

	typePasswords(t, "matkhau12345")
	if err := cmdUpload([]string{src}); err != nil {
		t.Fatal(err)
	}
	if len(fb.uploads) != 1 {
		t.Fatalf("server nhan %d upload, mong doi 1", len(fb.uploads))
	}

	// Những gì server nhìn thấy không được chứa bản rõ.
	up := fb.uploads[0]
	if up.Filename != "ghichu.txt" {
		t.Errorf("filename = %q", up.Filename)
	}
	ct, _ := base64.StdEncoding.DecodeString(up.Ciphertext)
	if bytes.Contains(ct, []byte("bi mat")) || bytes.Contains([]byte(up.Ciphertext), []byte("bi mat")) {
		t.Error("server nhin thay ban ro")
	}
	if len(ct) != len(plain)+crypto.TagSize {
		t.Errorf("ciphertext dai %d, mong doi %d", len(ct), len(plain)+crypto.TagSize)
	}
	nonce, _ := base64.StdEncoding.DecodeString(up.Nonce)
	wrapped, _ := base64.StdEncoding.DecodeString(up.WrappedKey)
	wrapNonce, _ := base64.StdEncoding.DecodeString(up.WrapNonce)
	if len(nonce) != 12 || len(wrapNonce) != 12 || len(wrapped) != 32+crypto.TagSize {
		t.Errorf("do dai nonce/wrapped_key sai: %d, %d, %d", len(nonce), len(wrapNonce), len(wrapped))
	}
	if !strings.Contains(out.String(), "note1") {
		t.Errorf("output upload khong chua note id: %q", out.String())
	}

	// Tải về và so sánh.
	dest := filepath.Join(t.TempDir(), "tai-ve.txt")
	typePasswords(t, "matkhau12345")
	if err := cmdDownload([]string{"-o", dest, "note1"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Errorf("noi dung tai ve %q khac ban goc %q", got, plain)
	}
}

func TestUploadBinaryAndEmptyFile(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	captureOut(t)

	bin := make([]byte, 5000)
	for i := range bin {
		bin[i] = byte(i * 7)
	}
	for _, c := range []struct {
		name string
		data []byte
	}{{"anh.bin", bin}, {"rong.txt", nil}} {
		typePasswords(t, "matkhau12345")
		if err := cmdUpload([]string{writeTemp(t, c.name, c.data)}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	for i, c := range [][]byte{bin, {}} {
		dest := filepath.Join(t.TempDir(), "out")
		typePasswords(t, "matkhau12345")
		if err := cmdDownload([]string{"-o", dest, fmt.Sprintf("note%d", i+1)}); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(dest)
		if !bytes.Equal(got, c) {
			t.Errorf("file %d tai ve khong khop", i+1)
		}
	}
	_ = fb
}

func TestEachNoteHasItsOwnKey(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	captureOut(t)
	src := writeTemp(t, "a.txt", []byte("cung noi dung"))

	for i := 0; i < 2; i++ {
		typePasswords(t, "matkhau12345")
		if err := cmdUpload([]string{src}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := fb.uploads[0], fb.uploads[1]
	if a.WrappedKey == b.WrappedKey || a.Ciphertext == b.Ciphertext ||
		a.Nonce == b.Nonce || a.WrapNonce == b.WrapNonce {
		t.Error("hai ghi chu cung noi dung phai co khoa, nonce va ciphertext khac nhau")
	}
}

func TestUploadWrongPassword(t *testing.T) {
	fb := newFakeBackend(t, "matkhau-dung-1")
	captureOut(t)
	typePasswords(t, "matkhau-sai-1")

	err := cmdUpload([]string{writeTemp(t, "a.txt", []byte("x"))})
	mustErrContain(t, err, "wrong password")
	if len(fb.uploads) != 0 {
		t.Error("sai mat khau thi khong duoc upload (khoa boc se khong bao gio mo lai duoc)")
	}
}

func TestUploadRejectsBadInput(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t) // không được hỏi mật khẩu

	// File không tồn tại.
	if err := cmdUpload([]string{filepath.Join(t.TempDir(), "khong-co.txt")}); err == nil {
		t.Error("file khong ton tai phai bao loi")
	}
	// Thư mục.
	mustErrContain(t, cmdUpload([]string{t.TempDir()}), "directory")
	// Quá lớn: dùng file sparse nên không tốn đĩa.
	big := filepath.Join(t.TempDir(), "lon.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(maxPlaintext + 1)
	f.Close()
	mustErrContain(t, cmdUpload([]string{big}), "too large")
	// Sai số tham số.
	if err := cmdUpload(nil); err == nil {
		t.Error("thieu tham so phai bao loi")
	}
	if len(fb.uploads) != 0 || fb.loginCalls != 0 {
		t.Error("dau vao sai khong duoc lien lac voi server")
	}
}

func TestDownloadWrongPassword(t *testing.T) {
	newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t, "matkhau12345")
	if err := cmdUpload([]string{writeTemp(t, "a.txt", []byte("noi dung"))}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "out.txt")
	typePasswords(t, "mat-khau-sai-1")
	mustErrContain(t, cmdDownload([]string{"-o", dest, "note1"}), "wrong password")
	if _, err := os.Stat(dest); err == nil {
		t.Error("giai ma that bai thi khong duoc tao file")
	}
}

func TestDownloadDetectsTampering(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t, "matkhau12345")
	if err := cmdUpload([]string{writeTemp(t, "a.txt", []byte("noi dung that"))}); err != nil {
		t.Fatal(err)
	}

	tamper := map[string]func(n *api.NoteResponse){
		"sua ciphertext": func(n *api.NoteResponse) {
			b, _ := base64.StdEncoding.DecodeString(n.Ciphertext)
			b[0] ^= 1
			n.Ciphertext = base64.StdEncoding.EncodeToString(b)
		},
		"sua nonce": func(n *api.NoteResponse) {
			b, _ := base64.StdEncoding.DecodeString(n.Nonce)
			b[0] ^= 1
			n.Nonce = base64.StdEncoding.EncodeToString(b)
		},
		"doi ten file": func(n *api.NoteResponse) { n.Filename = "khac.txt" },
		"sua khoa boc": func(n *api.NoteResponse) {
			b, _ := base64.StdEncoding.DecodeString(n.WrappedKey)
			b[0] ^= 1
			n.WrappedKey = base64.StdEncoding.EncodeToString(b)
		},
	}
	orig := *fb.notes["note1"]
	for name, f := range tamper {
		t.Run(name, func(t *testing.T) {
			n := orig
			f(&n)
			fb.mu.Lock()
			fb.notes["note1"] = &n
			fb.mu.Unlock()

			dest := filepath.Join(t.TempDir(), "out.txt")
			typePasswords(t, "matkhau12345")
			if err := cmdDownload([]string{"-o", dest, "note1"}); err == nil {
				t.Fatal("du lieu bi sua ma van giai ma thanh cong")
			}
			if _, err := os.Stat(dest); err == nil {
				t.Error("du lieu bi sua thi khong duoc ghi file")
			}
		})
	}
}

func TestDownloadOverwriteRules(t *testing.T) {
	newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t, "matkhau12345")
	if err := cmdUpload([]string{writeTemp(t, "a.txt", []byte("moi"))}); err != nil {
		t.Fatal(err)
	}

	dest := writeTemp(t, "co-san.txt", []byte("cu"))

	typePasswords(t, "matkhau12345")
	mustErrContain(t, cmdDownload([]string{"-o", dest, "note1"}), "already exists")
	if got, _ := os.ReadFile(dest); string(got) != "cu" {
		t.Error("file co san bi ghi de khi khong co -f")
	}

	typePasswords(t, "matkhau12345")
	if err := cmdDownload([]string{"-f", "-o", dest, "note1"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "moi" {
		t.Errorf("voi -f file phai bi ghi de, nhan duoc %q", got)
	}
}

func TestDownloadIntoDirectoryUsesSafeName(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t, "matkhau12345")
	if err := cmdUpload([]string{writeTemp(t, "a.txt", []byte("noi dung"))}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	typePasswords(t, "matkhau12345")
	if err := cmdDownload([]string{"-o", dir, "note1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.txt")); err != nil {
		t.Errorf("phai tao dir/a.txt: %v", err)
	}
	_ = fb
}

func TestDownloadMissingNote(t *testing.T) {
	newFakeBackend(t, "matkhau12345")
	captureOut(t)
	typePasswords(t) // 404 thì không được hỏi mật khẩu
	mustErrContain(t, cmdDownload([]string{"khong-co"}), "note not found")
}

func TestListAndDelete(t *testing.T) {
	fb := newFakeBackend(t, "matkhau12345")
	out := captureOut(t)

	if err := cmdList(nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No notes") {
		t.Errorf("danh sach rong: %q", out.String())
	}

	for _, name := range []string{"mot.txt", "hai.pdf"} {
		typePasswords(t, "matkhau12345")
		if err := cmdUpload([]string{writeTemp(t, name, []byte("12345"))}); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	if err := cmdList(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"note1", "note2", "mot.txt", "hai.pdf", "5 B"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list thieu %q:\n%s", want, out.String())
		}
	}

	// Trả lời "n" thì không xóa.
	typeStdin(t, "n\n")
	if err := cmdDelete([]string{"note1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fb.notes["note1"]; !ok {
		t.Error("tra loi n ma ghi chu van bi xoa")
	}

	// Trả lời "y" thì xóa.
	typeStdin(t, "y\n")
	if err := cmdDelete([]string{"note1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fb.notes["note1"]; ok {
		t.Error("tra loi y ma ghi chu khong bi xoa")
	}

	// -y bỏ qua hỏi.
	if err := cmdDelete([]string{"-y", "note2"}); err != nil {
		t.Fatal(err)
	}
	if len(fb.notes) != 0 {
		t.Error("con ghi chu sau khi xoa het")
	}

	// Xóa cái không tồn tại.
	mustErrContain(t, cmdDelete([]string{"-y", "note1"}), "note not found")
}

func TestNotesCommandsRequireLogin(t *testing.T) {
	t.Setenv("SN_HOME", t.TempDir()) // không có session
	captureOut(t)
	typePasswords(t)

	src := writeTemp(t, "a.txt", []byte("x"))
	for name, err := range map[string]error{
		"upload":   cmdUpload([]string{src}),
		"list":     cmdList(nil),
		"download": cmdDownload([]string{"x"}),
		"delete":   cmdDelete([]string{"-y", "x"}),
	} {
		if err == nil || !strings.Contains(err.Error(), "not logged in") {
			t.Errorf("%s khi chua dang nhap: %v", name, err)
		}
	}
}

func TestSafeFilename(t *testing.T) {
	cases := map[string]string{
		"ghichu.txt":        "ghichu.txt",
		"../../etc/passwd":  "passwd",
		`..\..\win\sys.ini`: "sys.ini",
		"a:b.txt":           "a_b.txt",
		`a<b>c?.txt`:        "a_b_c_.txt",
		"CON":               "_CON",
		"con.txt":           "_con.txt",
		"nul.tar.gz":        "_nul.tar.gz",
		"COM1":              "_COM1",
		"conn.txt":          "conn.txt",
		"ten dai.txt  ":     "ten dai.txt",
		"..":                "note",
		".":                 "note",
		"":                  "note",
		"...":               "note",
		"bao-cao-thang.pdf": "bao-cao-thang.pdf",
	}
	for in, want := range cases {
		if got := safeFilename(in); got != want {
			t.Errorf("safeFilename(%q) = %q, mong doi %q", in, got, want)
		}
	}
}

func TestValidateFilenameMatchesServer(t *testing.T) {
	cases := []struct {
		in   string
		okay bool
	}{
		{"a.txt", true},
		{"ghi chu (1).docx", true},
		{strings.Repeat("a", 255), true},
		{strings.Repeat("a", 256), false},
		{"", false},
		{".", false},
		{"..", false},
		{"a/b", false},
		{`a\b`, false},
		{"a\nb", false},
		{"a\x00b", false},
	}
	for _, c := range cases {
		if got := validateFilename(c.in) == ""; got != c.okay {
			t.Errorf("validateFilename(%q) hop le = %v, mong doi %v", c.in, got, c.okay)
		}
	}
}

func TestHumanSize(t *testing.T) {
	cases := map[int64]string{
		-5: "0 B", 0: "0 B", 5: "5 B", 1023: "1023 B",
		1024: "1.0 KB", 1536: "1.5 KB", 1 << 20: "1.0 MB", 10 << 20: "10.0 MB",
	}
	for in, want := range cases {
		if got := humanSize(in); got != want {
			t.Errorf("humanSize(%d) = %q, mong doi %q", in, got, want)
		}
	}
}
