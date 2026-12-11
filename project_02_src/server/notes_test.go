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

	"securenote/api"
)

// Các hàm newTestServer, call, mustRegister, mustLogin nằm trong auth_test.go.

func b64bytes(n int, fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, n))
}

func noteBody(filename string, ctLen int) map[string]string {
	return map[string]string{
		"filename":    filename,
		"ciphertext":  b64bytes(ctLen, 0xAB),
		"nonce":       b64bytes(12, 0x01),
		"wrapped_key": b64bytes(48, 0x02),
		"wrap_nonce":  b64bytes(12, 0x03),
	}
}

// userToken đăng ký, đăng nhập và trả về token của user.
func userToken(t *testing.T, ts *httptest.Server, user string) string {
	t.Helper()
	mustRegister(t, ts, user, "matkhau12345")
	return mustLogin(t, ts, user, "matkhau12345").Token
}

func uploadNote(t *testing.T, ts *httptest.Server, token, filename string, ctLen int) string {
	t.Helper()
	code, body := call(t, ts, "POST", "/notes", noteBody(filename, ctLen), token)
	if code != http.StatusCreated {
		t.Fatalf("upload %q: got %d, body %s", filename, code, body)
	}
	var res api.NoteUploadResponse
	if err := json.Unmarshal(body, &res); err != nil || res.NoteID == "" {
		t.Fatalf("thieu note_id: %s", body)
	}
	return res.NoteID
}

func listNotes(t *testing.T, ts *httptest.Server, token string) []api.NoteSummary {
	t.Helper()
	code, body := call(t, ts, "GET", "/notes", nil, token)
	if code != http.StatusOK {
		t.Fatalf("list: got %d, body %s", code, body)
	}
	var res api.NoteListResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	return res.Notes
}

func insertShare(t *testing.T, s *Server, id, noteID string, expires time.Time, revoked int) {
	t.Helper()
	_, err := s.db.Exec(
		`INSERT INTO shares (id, note_id, expires_at, revoked, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, noteID, expires.UTC().Format(time.RFC3339), revoked, time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestNotesRequireAuth(t *testing.T) {
	ts, _ := newTestServer(t)
	for _, c := range []struct{ method, path string }{
		{"POST", "/notes"},
		{"GET", "/notes"},
		{"GET", "/notes/abc"},
		{"DELETE", "/notes/abc"},
	} {
		code, _ := call(t, ts, c.method, c.path, nil, "")
		if code != http.StatusUnauthorized {
			t.Errorf("%s %s khong co token: got %d, want 401", c.method, c.path, code)
		}
	}
}

func TestUploadValidation(t *testing.T) {
	ts, _ := newTestServer(t)
	token := userToken(t, ts, "alice")

	with := func(key, val string) map[string]string {
		b := noteBody("a.txt", 32)
		b[key] = val
		return b
	}
	without := func(key string) map[string]string {
		b := noteBody("a.txt", 32)
		delete(b, key)
		return b
	}

	cases := []struct {
		name string
		body map[string]string
		want int
	}{
		{"hop le", noteBody("ghichu.txt", 32), 201},
		{"filename co dau tieng Viet", noteBody("ghi ch\u00fa.txt", 32), 201},
		{"ciphertext dung 16 byte (chi co tag)", noteBody("empty.txt", 16), 201},

		{"filename rong", noteBody("", 32), 400},
		{"filename 256 ky tu", noteBody(strings.Repeat("a", 256), 32), 400},
		{"filename co dau /", noteBody("a/b.txt", 32), 400},
		{"filename co dau \\", noteBody("a\\b.txt", 32), 400},
		{"filename ..", noteBody("..", 32), 400},
		{"ciphertext khong phai base64", with("ciphertext", "!!!"), 400},
		{"ciphertext ngan hon tag GCM", noteBody("a.txt", 15), 400},
		{"nonce 11 byte", with("nonce", b64bytes(11, 1)), 400},
		{"wrap_nonce 13 byte", with("wrap_nonce", b64bytes(13, 1)), 400},
		{"wrapped_key rong", with("wrapped_key", ""), 400},
		{"thieu ciphertext", without("ciphertext"), 400},
		{"thieu nonce", without("nonce"), 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := call(t, ts, "POST", "/notes", c.body, token)
			if code != c.want {
				t.Fatalf("got %d, want %d, body %s", code, c.want, body)
			}
			if c.want >= 400 && !strings.Contains(string(body), `"error"`) {
				t.Errorf("loi phai co dang {\"error\": ...}, nhan duoc %s", body)
			}
		})
	}

	t.Run("body khong phai JSON", func(t *testing.T) {
		code, _ := call(t, ts, "POST", "/notes", "khong phai json", token)
		if code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", code)
		}
	})
}

func TestUploadTooLarge(t *testing.T) {
	ts, _ := newTestServer(t)
	token := userToken(t, ts, "bigguy")

	code, body := call(t, ts, "POST", "/notes", noteBody("big.bin", maxCiphertext+1), token)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413, body %s", code, body)
	}
	if n := len(listNotes(t, ts, token)); n != 0 {
		t.Errorf("ghi chu qua lon khong duoc luu, nhung co %d ghi chu", n)
	}
}

// Server phải trả lại đúng từng byte đã nhận (nó chỉ lưu, không biến đổi gì).
func TestUploadDownloadRoundTrip(t *testing.T) {
	ts, _ := newTestServer(t)
	token := userToken(t, ts, "bob")

	ct := make([]byte, 100)
	for i := range ct {
		ct[i] = byte(i*7 + 3)
	}
	body := noteBody("secret.txt", 100)
	body["ciphertext"] = base64.StdEncoding.EncodeToString(ct)

	code, resp := call(t, ts, "POST", "/notes", body, token)
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %s", code, resp)
	}
	var up api.NoteUploadResponse
	json.Unmarshal(resp, &up)

	code, resp = call(t, ts, "GET", "/notes/"+up.NoteID, nil, token)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, resp)
	}
	var got api.NoteResponse
	if err := json.Unmarshal(resp, &got); err != nil {
		t.Fatal(err)
	}
	if got.NoteID != up.NoteID || got.Filename != "secret.txt" {
		t.Errorf("id hoac filename sai: %+v", got)
	}
	for field, pair := range map[string][2]string{
		"ciphertext":  {got.Ciphertext, body["ciphertext"]},
		"nonce":       {got.Nonce, body["nonce"]},
		"wrapped_key": {got.WrappedKey, body["wrapped_key"]},
		"wrap_nonce":  {got.WrapNonce, body["wrap_nonce"]},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s khac du lieu da gui", field)
		}
	}
}

func TestListNotes(t *testing.T) {
	ts, s := newTestServer(t)
	alice := userToken(t, ts, "alice")
	bob := userToken(t, ts, "bob")

	if n := listNotes(t, ts, alice); n == nil || len(n) != 0 {
		t.Fatalf("danh sach rong phai la mang rong, nhan duoc %#v", n)
	}

	id1 := uploadNote(t, ts, alice, "a.txt", 100)
	id2 := uploadNote(t, ts, alice, "b.txt", 200)
	uploadNote(t, ts, bob, "bob.txt", 50)

	// id1: 1 share con hieu luc, 1 share het han, 1 share da thu hoi  => share_count = 1
	insertShare(t, s, "s-active", id1, time.Now().Add(time.Hour), 0)
	insertShare(t, s, "s-expired", id1, time.Now().Add(-time.Hour), 0)
	insertShare(t, s, "s-revoked", id1, time.Now().Add(time.Hour), 1)

	notes := listNotes(t, ts, alice)
	if len(notes) != 2 {
		t.Fatalf("alice phai thay 2 ghi chu, thay %d", len(notes))
	}
	byID := map[string]api.NoteSummary{}
	for _, n := range notes {
		byID[n.NoteID] = n
	}
	if n := byID[id1]; n.Filename != "a.txt" || n.Size != 100 || n.ShareCount != 1 {
		t.Errorf("ghi chu 1 sai: %+v", n)
	}
	if n := byID[id2]; n.Filename != "b.txt" || n.Size != 200 || n.ShareCount != 0 {
		t.Errorf("ghi chu 2 sai: %+v", n)
	}
	for _, n := range notes {
		if _, err := time.Parse(time.RFC3339, n.CreatedAt); err != nil {
			t.Errorf("created_at sai dinh dang: %q", n.CreatedAt)
		}
	}

	if got := listNotes(t, ts, bob); len(got) != 1 || got[0].Filename != "bob.txt" {
		t.Errorf("bob chi duoc thay ghi chu cua minh: %+v", got)
	}
}

// Người dùng khác không được đọc hoặc xóa ghi chú của mình, và không biết nó có tồn tại.
func TestNotesIsolation(t *testing.T) {
	ts, _ := newTestServer(t)
	alice := userToken(t, ts, "alice")
	bob := userToken(t, ts, "bob")
	id := uploadNote(t, ts, alice, "private.txt", 64)

	if code, _ := call(t, ts, "GET", "/notes/"+id, nil, bob); code != http.StatusNotFound {
		t.Errorf("bob GET ghi chu cua alice: got %d, want 404", code)
	}
	if code, _ := call(t, ts, "DELETE", "/notes/"+id, nil, bob); code != http.StatusNotFound {
		t.Errorf("bob DELETE ghi chu cua alice: got %d, want 404", code)
	}
	if code, _ := call(t, ts, "GET", "/notes/"+id, nil, alice); code != http.StatusOK {
		t.Errorf("alice van phai doc duoc ghi chu cua minh: got %d", code)
	}

	// Ghi chu khong ton tai cung tra 404 giong het (khong lo thong tin).
	c1, b1 := call(t, ts, "GET", "/notes/"+id, nil, bob)
	c2, b2 := call(t, ts, "GET", "/notes/khongtontai", nil, bob)
	if c1 != c2 || !bytes.Equal(b1, b2) {
		t.Errorf("ghi chu cua nguoi khac va ghi chu khong ton tai phai tra loi giong nhau: (%d %s) (%d %s)", c1, b1, c2, b2)
	}
}

func TestDeleteNote(t *testing.T) {
	ts, s := newTestServer(t)
	token := userToken(t, ts, "alice")
	id := uploadNote(t, ts, token, "a.txt", 64)
	insertShare(t, s, "s1", id, time.Now().Add(time.Hour), 0)
	insertShare(t, s, "s2", id, time.Now().Add(time.Hour), 0)

	if code, _ := call(t, ts, "DELETE", "/notes/"+id, nil, token); code != http.StatusNoContent {
		t.Fatalf("delete: got %d, want 204", code)
	}
	if code, _ := call(t, ts, "GET", "/notes/"+id, nil, token); code != http.StatusNotFound {
		t.Errorf("sau khi xoa, GET phai 404, got %d", code)
	}
	if n := len(listNotes(t, ts, token)); n != 0 {
		t.Errorf("sau khi xoa, danh sach phai rong, con %d", n)
	}
	if code, _ := call(t, ts, "DELETE", "/notes/"+id, nil, token); code != http.StatusNotFound {
		t.Errorf("xoa lan hai phai 404, got %d", code)
	}

	var shares int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM shares WHERE note_id = ?`, id).Scan(&shares); err != nil {
		t.Fatal(err)
	}
	if shares != 0 {
		t.Errorf("xoa ghi chu phai xoa luon cac share, con %d", shares)
	}
}
