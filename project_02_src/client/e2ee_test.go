package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"securenote/api"
	"securenote/crypto"
)

// ---------------------------------------------------------------- server giả nhiều người dùng

type wUser struct {
	name, password, token, home string
	kdfSalt                     []byte
	pubkey                      []byte
}

type wNote struct {
	owner                                          string
	filename, ciphertext, nonce, wrappedKey, wrapN string
}

type wShare struct {
	noteID           string
	expires          time.Time
	max, count       int
	revoked          bool
	recipient        string
	wrapped, ephPubK string
}

// world mô phỏng đúng các quy tắc của server thật (API.md mục 8 đến 11):
// 404 -> 410 (hết hạn, thu hồi, hết lượt) -> 401 -> 403 (không phải người nhận);
// mỗi lần GET /s/{id} thành công tiêu tốn một lượt.
type world struct {
	t          *testing.T
	mu         sync.Mutex
	users      map[string]*wUser
	notes      map[string]*wNote
	order      []string
	shares     map[string]*wShare
	shareN     int
	accessGets int // số lần GET /s/{id} đến được server
	pubkeyPuts int
}

func pwOf(name string) string { return name + "-secret-pw" }

func newWorld(t *testing.T, names ...string) *world {
	t.Helper()
	w := &world{
		t:      t,
		users:  map[string]*wUser{},
		notes:  map[string]*wNote{},
		shares: map[string]*wShare{},
	}
	for i, n := range names {
		w.users[n] = &wUser{
			name: n, password: pwOf(n), token: "tok-" + n, home: t.TempDir(),
			kdfSalt: bytes.Repeat([]byte{byte(i + 1)}, 16),
		}
	}

	reply := func(rw http.ResponseWriter, status int, v any) {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		if v != nil {
			json.NewEncoder(rw).Encode(v)
		}
	}
	msg := func(m string) map[string]string { return map[string]string{"error": m} }
	userOf := func(r *http.Request) *wUser { // gọi khi đã giữ w.mu
		h := r.Header.Get("Authorization")
		for _, u := range w.users {
			if h == "Bearer "+u.token {
				return u
			}
		}
		return nil
	}

	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", func(rw http.ResponseWriter, r *http.Request) {
		var req api.LoginRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.mu.Lock()
		defer w.mu.Unlock()
		u, ok := w.users[req.Username]
		if !ok || u.password != req.Password {
			reply(rw, 401, msg("invalid credentials"))
			return
		}
		reply(rw, 200, api.LoginResponse{
			Token:     u.token,
			ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			KDFSalt:   base64.StdEncoding.EncodeToString(u.kdfSalt),
		})
	})

	mux.HandleFunc("PUT /me/pubkey", func(rw http.ResponseWriter, r *http.Request) {
		var req api.PubKeyRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		key, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil || len(key) != 32 {
			reply(rw, 400, msg("public_key must be 32 bytes"))
			return
		}
		u.pubkey = key
		w.pubkeyPuts++
		rw.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /users/{username}/pubkey", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if userOf(r) == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		u, ok := w.users[r.PathValue("username")]
		if !ok || u.pubkey == nil {
			reply(rw, 404, msg("public key not found"))
			return
		}
		reply(rw, 200, api.PubKeyResponse{Username: u.name, PublicKey: base64.StdEncoding.EncodeToString(u.pubkey)})
	})

	mux.HandleFunc("POST /notes", func(rw http.ResponseWriter, r *http.Request) {
		var req api.NoteUploadRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		id := fmt.Sprintf("n%d", len(w.order)+1)
		w.notes[id] = &wNote{
			owner: u.name, filename: req.Filename, ciphertext: req.Ciphertext,
			nonce: req.Nonce, wrappedKey: req.WrappedKey, wrapN: req.WrapNonce,
		}
		w.order = append(w.order, id)
		reply(rw, 201, api.NoteUploadResponse{NoteID: id})
	})

	mux.HandleFunc("GET /notes/{id}", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		n, ok := w.notes[r.PathValue("id")]
		if !ok || n.owner != u.name {
			reply(rw, 404, msg("note not found"))
			return
		}
		reply(rw, 200, api.NoteResponse{
			NoteID: r.PathValue("id"), Filename: n.filename, Ciphertext: n.ciphertext,
			Nonce: n.nonce, WrappedKey: n.wrappedKey, WrapNonce: n.wrapN,
		})
	})

	mux.HandleFunc("POST /notes/{id}/shares", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			ExpiresAt           string `json:"expires_at"`
			MaxAccess           int    `json:"max_access"`
			RequireAuth         bool   `json:"require_auth"`
			Recipient           string `json:"recipient"`
			RecipientWrappedKey string `json:"recipient_wrapped_key"`
			EphemeralPublicKey  string `json:"ephemeral_public_key"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		err := dec.Decode(&req)

		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		n, ok := w.notes[r.PathValue("id")]
		if !ok || n.owner != u.name {
			reply(rw, 404, msg("note not found"))
			return
		}
		if err != nil {
			reply(rw, 400, msg("invalid json"))
			return
		}
		exp, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil || !exp.After(time.Now()) || exp.After(time.Now().Add(30*24*time.Hour)) {
			reply(rw, 400, msg("invalid expires_at"))
			return
		}
		if req.Recipient != "" {
			if _, ok := w.users[req.Recipient]; !ok {
				reply(rw, 400, msg("recipient not found"))
				return
			}
			eph, e1 := base64.StdEncoding.DecodeString(req.EphemeralPublicKey)
			wr, e2 := base64.StdEncoding.DecodeString(req.RecipientWrappedKey)
			if e1 != nil || len(eph) != 32 || e2 != nil || len(wr) == 0 {
				reply(rw, 400, msg("invalid e2ee fields"))
				return
			}
		}
		w.shareN++
		id := fmt.Sprintf("s%d", w.shareN)
		w.shares[id] = &wShare{
			noteID: r.PathValue("id"), expires: exp, max: req.MaxAccess,
			recipient: req.Recipient, wrapped: req.RecipientWrappedKey, ephPubK: req.EphemeralPublicKey,
		}
		reply(rw, 201, map[string]string{"share_id": id, "expires_at": exp.Format(time.RFC3339)})
	})

	live := func(sh *wShare) bool {
		return !sh.revoked && time.Now().Before(sh.expires) && (sh.max == 0 || sh.count < sh.max)
	}

	mux.HandleFunc("GET /s/{id}", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.accessGets++
		sh, ok := w.shares[r.PathValue("id")]
		if !ok {
			reply(rw, 404, msg("share not found"))
			return
		}
		if !live(sh) {
			reply(rw, 410, msg("share expired or revoked"))
			return
		}
		u := userOf(r)
		if sh.recipient != "" {
			if u == nil {
				reply(rw, 401, msg("login required"))
				return
			}
			if u.name != sh.recipient {
				reply(rw, 403, msg("share is for another recipient"))
				return
			}
		}
		n := w.notes[sh.noteID]
		sh.count++
		out := map[string]string{"filename": n.filename, "ciphertext": n.ciphertext, "nonce": n.nonce}
		if sh.recipient != "" {
			out["ephemeral_public_key"] = sh.ephPubK
			out["recipient_wrapped_key"] = sh.wrapped
		}
		reply(rw, 200, out)
	})

	mux.HandleFunc("GET /shared-with-me", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		items := []api.SharedWithMeItem{}
		for i := 1; i <= w.shareN; i++ {
			id := fmt.Sprintf("s%d", i)
			sh := w.shares[id]
			if sh.recipient != u.name || !live(sh) {
				continue
			}
			n := w.notes[sh.noteID]
			items = append(items, api.SharedWithMeItem{
				ShareID: id, Filename: n.filename, From: n.owner,
				ExpiresAt: sh.expires.Format(time.RFC3339),
			})
		}
		reply(rw, 200, api.SharedWithMeResponse{Shares: items})
	})

	mux.HandleFunc("DELETE /shares/{id}", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		u := userOf(r)
		if u == nil {
			reply(rw, 401, msg("missing or invalid token"))
			return
		}
		sh, ok := w.shares[r.PathValue("id")]
		if !ok || w.notes[sh.noteID].owner != u.name {
			reply(rw, 404, msg("share not found"))
			return
		}
		sh.revoked = true
		rw.WriteHeader(http.StatusNoContent)
	})

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	t.Setenv("SN_SERVER", ts.URL)
	return w
}

// as đóng vai một người dùng trên "máy của họ": thư mục SN_HOME riêng, đã đăng nhập sẵn.
func (w *world) as(name string) {
	w.t.Helper()
	u := w.users[name]
	w.t.Setenv("SN_HOME", u.home)
	if err := SaveSession(&Session{
		Username: name, Token: u.token,
		ExpiresAt: time.Now().Add(time.Hour), KDFSalt: base64.StdEncoding.EncodeToString(u.kdfSalt),
	}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) keygen(name string) {
	w.t.Helper()
	w.as(name)
	typePasswords(w.t, pwOf(name))
	if err := cmdKeygen(nil); err != nil {
		w.t.Fatalf("keygen %s: %v", name, err)
	}
}

func (w *world) upload(name, filename string, data []byte) string {
	w.t.Helper()
	w.as(name)
	typePasswords(w.t, pwOf(name))
	if err := cmdUpload([]string{writeTemp(w.t, filename, data)}); err != nil {
		w.t.Fatalf("upload: %v", err)
	}
	return w.order[len(w.order)-1]
}

// shareTo chạy `share -to ...` bằng tài khoản name và trả về share_id vừa tạo.
func (w *world) shareTo(name string, args ...string) string {
	w.t.Helper()
	w.as(name)
	typePasswords(w.t, pwOf(name))
	before := w.shareN
	if err := cmdShare(args); err != nil {
		w.t.Fatalf("share %v: %v", args, err)
	}
	if w.shareN != before+1 {
		w.t.Fatalf("server khong tao share moi")
	}
	return fmt.Sprintf("s%d", w.shareN)
}

func (w *world) open(name, id, dest string, password string) error {
	w.t.Helper()
	w.as(name)
	typePasswords(w.t, password)
	return cmdOpen([]string{"-o", dest, id})
}

func destPath(t *testing.T) string { return filepath.Join(t.TempDir(), "out.bin") }

func mustNotExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); err == nil {
		t.Errorf("file %s khong duoc ton tai", p)
	}
}

// ---------------------------------------------------------------- test

func TestE2EEFullFlow(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	out := captureOut(t)
	plain := []byte("chi bob doc duoc: so tai khoan 123456789")

	w.keygen("bob")
	bob := w.users["bob"]
	if len(bob.pubkey) != 32 {
		t.Fatalf("server khong nhan public key cua bob: %d byte", len(bob.pubkey))
	}
	if !strings.Contains(out.String(), crypto.Fingerprint(bob.pubkey)) {
		t.Errorf("keygen phai in fingerprint: %q", out.String())
	}

	noteID := w.upload("alice", "tai-lieu.txt", plain)

	out.Reset()
	id := w.shareTo("alice", "-to", "bob", "-t", "1h", noteID)
	if !strings.Contains(out.String(), crypto.Fingerprint(bob.pubkey)) {
		t.Errorf("share phai in fingerprint cua nguoi nhan: %q", out.String())
	}
	if !strings.Contains(out.String(), "client open "+id) {
		t.Errorf("share phai huong dan nguoi nhan mo bang share_id: %q", out.String())
	}
	if strings.Contains(out.String(), "#") {
		t.Errorf("share E2EE khong duoc tao link chua khoa: %q", out.String())
	}

	// Server chỉ giữ khóa công khai tạm và khóa đã bọc.
	sh := w.shares[id]
	eph, _ := base64.StdEncoding.DecodeString(sh.ephPubK)
	wrapped, _ := base64.StdEncoding.DecodeString(sh.wrapped)
	if sh.recipient != "bob" || len(eph) != 32 || len(wrapped) != 12+32+16 {
		t.Errorf("share luu tren server sai: recipient=%q eph=%d wrapped=%d", sh.recipient, len(eph), len(wrapped))
	}

	// Bob thấy trong hộp thư.
	w.as("bob")
	out.Reset()
	if err := cmdInbox(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{id, "tai-lieu.txt", "alice"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("inbox thieu %q:\n%s", want, out.String())
		}
	}

	// Bob mở bằng share_id.
	dest := destPath(t)
	if err := w.open("bob", id, dest, pwOf("bob")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, plain) {
		t.Errorf("noi dung bob nhan duoc %q khac ban goc %q", got, plain)
	}
}

func TestE2EEOnlyTheRecipientCanOpen(t *testing.T) {
	w := newWorld(t, "alice", "bob", "carol")
	captureOut(t)
	w.keygen("bob")
	w.keygen("carol")
	noteID := w.upload("alice", "a.txt", []byte("rieng cho bob"))
	id := w.shareTo("alice", "-to", "bob", noteID)

	// Carol và chính chủ ghi chú (alice) đều không mở được: không có trong hộp thư của họ.
	for _, who := range []string{"carol", "alice"} {
		dest := destPath(t)
		err := w.open(who, id, dest, pwOf(who))
		mustErrContain(t, err, "not found in your inbox")
		mustNotExist(t, dest)
	}
	if w.accessGets != 0 {
		t.Errorf("nguoi khong phai nguoi nhan khong duoc ton luot, nhung server nhan %d lan GET /s", w.accessGets)
	}

	// Ngay cả khi Carol gọi thẳng API và lấy được dữ liệu, khóa riêng của Carol cũng không mở được.
	w.as("carol")
	kf, err := loadKeyFile("carol")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := kf.unlock(pwOf("carol"), w.users["carol"].kdfSalt)
	if err != nil {
		t.Fatal(err)
	}
	sh := w.shares[id]
	eph, _ := base64.StdEncoding.DecodeString(sh.ephPubK)
	wrapped, _ := base64.StdEncoding.DecodeString(sh.wrapped)
	for _, name := range []string{"bob", "carol"} {
		if _, err := crypto.UnwrapKeyFromSender(priv, eph, wrapped, name, "a.txt"); err == nil {
			t.Errorf("khoa rieng cua carol mo duoc khoa danh cho bob (recipient=%q)", name)
		}
	}
}

func TestE2EEWrongPasswordDoesNotBurnAnAccess(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("noi dung"))
	id := w.shareTo("alice", "-to", "bob", "-n", "1", noteID)

	dest := destPath(t)
	mustErrContain(t, w.open("bob", id, dest, "mat-khau-sai-1"), "wrong password")
	mustNotExist(t, dest)
	if w.accessGets != 0 {
		t.Fatalf("sai mat khau khong duoc ton luot, server nhan %d lan GET /s", w.accessGets)
	}

	// Link chỉ có 1 lượt nhưng vẫn còn nguyên: nhập đúng mật khẩu là mở được.
	if err := w.open("bob", id, dest, pwOf("bob")); err != nil {
		t.Fatal(err)
	}
	if w.accessGets != 1 {
		t.Errorf("mo thanh cong phai ton dung 1 luot, nhan duoc %d", w.accessGets)
	}
}

func TestE2EEShareToUserWithoutKey(t *testing.T) {
	w := newWorld(t, "alice", "dave")
	captureOut(t)
	noteID := w.upload("alice", "a.txt", []byte("x"))

	w.as("alice")
	typePasswords(t) // chưa có khóa người nhận thì không được hỏi mật khẩu
	mustErrContain(t, cmdShare([]string{"-to", "dave", noteID}), "has not registered")
	mustErrContain(t, cmdShare([]string{"-to", "khong.co.ai", noteID}), "has not registered")
	if w.shareN != 0 {
		t.Error("khong duoc tao share khi nguoi nhan chua co khoa")
	}
}

func TestE2EEShareRejectsBadFlagsWithoutNetwork(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("x"))

	w.as("alice")
	typePasswords(t) // không được hỏi mật khẩu
	cases := [][]string{
		{"-to", "a/b", noteID},                        // username sai định dạng
		{"-to", "alice", noteID},                      // tự chia sẻ cho mình
		{"-to", "bob", "-base", "http://x:1", noteID}, // -base chỉ cho link công khai
		{"-to", "bob", "-auth", noteID},               // -auth chỉ cho link công khai
		{"-to", "bob", "-t", "abc", noteID},           // thời hạn sai
		{"-to", "bob", "-n", "-1", noteID},            // số lượt sai
	}
	for _, args := range cases {
		if err := cmdShare(args); err == nil {
			t.Errorf("share %v phai bao loi", args)
		}
	}
	if w.shareN != 0 {
		t.Error("tham so sai khong duoc tao share")
	}
}

func TestE2EEMaxAccessRevokeAndExpiry(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("noi dung"))

	// Hết lượt: -n 1 thì lần mở thứ hai không còn trong hộp thư.
	id1 := w.shareTo("alice", "-to", "bob", "-n", "1", noteID)
	if err := w.open("bob", id1, destPath(t), pwOf("bob")); err != nil {
		t.Fatal(err)
	}
	mustErrContain(t, w.open("bob", id1, destPath(t), pwOf("bob")), "not found in your inbox")

	// Thu hồi.
	id2 := w.shareTo("alice", "-to", "bob", noteID)
	w.as("alice")
	if err := cmdUnshare([]string{id2}); err != nil {
		t.Fatal(err)
	}
	mustErrContain(t, w.open("bob", id2, destPath(t), pwOf("bob")), "not found in your inbox")

	// Hết hạn.
	id3 := w.shareTo("alice", "-to", "bob", "-t", "1h", noteID)
	w.mu.Lock()
	w.shares[id3].expires = time.Now().Add(-time.Minute)
	w.mu.Unlock()
	mustErrContain(t, w.open("bob", id3, destPath(t), pwOf("bob")), "not found in your inbox")
}

func TestE2EEDetectsTamperingByServer(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("noi dung that"))
	id := w.shareTo("alice", "-to", "bob", noteID)

	flip := func(b64 string) string {
		b, _ := base64.StdEncoding.DecodeString(b64)
		b[0] ^= 1
		return base64.StdEncoding.EncodeToString(b)
	}
	sh, note := w.shares[id], w.notes[noteID]
	orig := struct{ wrapped, eph, filename, ciphertext string }{sh.wrapped, sh.ephPubK, note.filename, note.ciphertext}
	restore := func() {
		sh.wrapped, sh.ephPubK, note.filename, note.ciphertext = orig.wrapped, orig.eph, orig.filename, ""+orig.ciphertext
	}

	cases := []struct {
		name    string
		mutate  func()
		wantErr string
	}{
		{"sua khoa da boc", func() { sh.wrapped = flip(sh.wrapped) }, "cannot unwrap"},
		{"sua khoa cong khai tam", func() { sh.ephPubK = flip(sh.ephPubK) }, "cannot unwrap"},
		{"doi ten file", func() { note.filename = "khac.txt" }, "cannot unwrap"},
		{"sua ciphertext", func() { note.ciphertext = flip(note.ciphertext) }, "cannot decrypt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			restore()
			c.mutate()
			dest := destPath(t)
			mustErrContain(t, w.open("bob", id, dest, pwOf("bob")), c.wantErr)
			mustNotExist(t, dest)
		})
	}

	// Sau khi hoàn nguyên, dữ liệu nguyên vẹn thì mở được (chứng tỏ các lỗi trên đúng là do bị sửa).
	restore()
	dest := destPath(t)
	if err := w.open("bob", id, dest, pwOf("bob")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "noi dung that" {
		t.Errorf("noi dung = %q", got)
	}
}

func TestKeygenIsIdempotentAndProtectsThePrivateKey(t *testing.T) {
	w := newWorld(t, "bob")
	out := captureOut(t)
	w.keygen("bob")

	p, _ := keyPath("bob")
	first, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var kf keyFile
	if err := json.Unmarshal(first, &kf); err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(kf.PublicKey)
	sealed, _ := base64.StdEncoding.DecodeString(kf.EncryptedPrivateKey)
	nonce, _ := base64.StdEncoding.DecodeString(kf.Nonce)
	if !bytes.Equal(pub, w.users["bob"].pubkey) {
		t.Error("public key trong file khac public key tren server")
	}
	if len(sealed) != 32+16 || len(nonce) != 12 {
		t.Errorf("khoa rieng phai duoc ma hoa AES-GCM (48 byte) nhung dai %d, nonce %d", len(sealed), len(nonce))
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Errorf("quyen file khoa la %v, mong doi 0600", st.Mode().Perm())
		}
	}

	// Chạy lại: không hỏi mật khẩu, không đổi khóa, chỉ đăng ký lại public key.
	typePasswords(t)
	out.Reset()
	if err := cmdKeygen(nil); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(p)
	if !bytes.Equal(first, second) {
		t.Error("keygen lan hai khong duoc doi khoa")
	}
	if w.pubkeyPuts != 2 {
		t.Errorf("public key phai duoc dang ky lai, so lan PUT = %d", w.pubkeyPuts)
	}
	if !strings.Contains(out.String(), "already have") {
		t.Errorf("output: %q", out.String())
	}
}

func TestKeygenWrongPasswordCreatesNothing(t *testing.T) {
	w := newWorld(t, "bob")
	captureOut(t)
	w.as("bob")
	typePasswords(t, "mat-khau-sai-1")
	mustErrContain(t, cmdKeygen(nil), "wrong password")

	p, _ := keyPath("bob")
	mustNotExist(t, p)
	if w.users["bob"].pubkey != nil {
		t.Error("sai mat khau thi khong duoc dang ky public key")
	}
}

func TestKeygenRequiresLogin(t *testing.T) {
	newWorld(t, "bob")
	captureOut(t)
	t.Setenv("SN_HOME", t.TempDir()) // chưa đăng nhập
	typePasswords(t)
	mustErrContain(t, cmdKeygen(nil), "not logged in")
	if err := cmdKeygen([]string{"x"}); err == nil {
		t.Error("tham so thua phai bao loi")
	}
}

func TestOpenE2EEWithoutLocalKey(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("x"))
	id := w.shareTo("alice", "-to", "bob", noteID)

	// Giả lập Bob mở trên máy khác, nơi không có khóa riêng.
	w.as("bob")
	p, _ := keyPath("bob")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	typePasswords(t) // không có khóa thì không được hỏi mật khẩu
	mustErrContain(t, cmdOpen([]string{"-o", destPath(t), id}), "no E2EE key")
	if w.accessGets != 0 {
		t.Error("thieu khoa rieng khong duoc ton luot truy cap")
	}
}

func TestOpenE2EEDetectsModifiedKeyFile(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "a.txt", []byte("x"))
	id := w.shareTo("alice", "-to", "bob", noteID)

	// Đánh tráo public key trong file khóa của Bob bằng public key khác.
	w.as("bob")
	other, _ := crypto.GenerateKeyPair()
	kf, _ := loadKeyFile("bob")
	kf.PublicKey = base64.StdEncoding.EncodeToString(other.PublicKey().Bytes())
	if err := saveKeyFile(kf); err != nil {
		t.Fatal(err)
	}
	mustErrContain(t, w.open("bob", id, destPath(t), pwOf("bob")), "cannot unlock your private key")
	if w.accessGets != 0 {
		t.Error("file khoa bi sua khong duoc ton luot")
	}
}

func TestInboxEmptyAndErrors(t *testing.T) {
	w := newWorld(t, "bob")
	out := captureOut(t)
	w.as("bob")
	if err := cmdInbox(nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No notes shared with you") {
		t.Errorf("inbox rong: %q", out.String())
	}
	if err := cmdInbox([]string{"x"}); err == nil {
		t.Error("tham so thua phai bao loi")
	}
	tokenless(t)
	mustErrContain(t, cmdInbox(nil), "not logged in")
}

func TestOpenBareShareIDNeedsLogin(t *testing.T) {
	newWorld(t, "bob")
	captureOut(t)
	t.Setenv("SN_HOME", t.TempDir())
	typePasswords(t)
	mustErrContain(t, cmdOpen([]string{"abc"}), "not logged in")
}

func TestPublicLinkWithoutKeyPointsToE2EE(t *testing.T) {
	newWorld(t, "bob")
	captureOut(t)
	typePasswords(t)
	err := cmdOpen([]string{"http://127.0.0.1:1/s/abc"})
	mustErrContain(t, err, "share_id")
}

func TestPublicShareStillWorksAlongsideE2EE(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	out := captureOut(t)
	w.keygen("bob")
	noteID := w.upload("alice", "cong-khai.txt", []byte("ai co link cung doc duoc"))

	// Một link công khai và một share E2EE cho cùng một ghi chú.
	w.as("alice")
	out.Reset()
	typePasswords(t, pwOf("alice"))
	if err := cmdShare([]string{"-t", "1h", noteID}); err != nil {
		t.Fatal(err)
	}
	var link string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "http") {
			link = f
		}
	}
	if !strings.Contains(link, "#") {
		t.Fatalf("khong thay link cong khai: %q", out.String())
	}
	w.shareTo("alice", "-to", "bob", noteID)

	dest := destPath(t)
	typePasswords(t)
	if err := cmdOpen([]string{"-o", dest, link}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "ai co link cung doc duoc" {
		t.Errorf("noi dung = %q", got)
	}
}
