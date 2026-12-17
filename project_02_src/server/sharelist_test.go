package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"securenote/api"
)

// Dùng lại: newTestServer, call, userToken, uploadNote, mustShare, getShare, b64bytes, isoIn.

func sharedWithMe(t *testing.T, ts *httptest.Server, token string) []api.SharedWithMeItem {
	t.Helper()
	code, body := call(t, ts, "GET", "/shared-with-me", nil, token)
	if code != http.StatusOK {
		t.Fatalf("shared-with-me: got %d, body %s", code, body)
	}
	var res api.SharedWithMeResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Shares == nil {
		t.Fatalf("danh sach rong phai la mang [], khong phai null: %s", body)
	}
	return res.Shares
}

func recipientShare(t *testing.T, ts *httptest.Server, owner, noteID, recipient string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{
		"recipient":             recipient,
		"recipient_wrapped_key": b64bytes(48, 0x08),
		"ephemeral_public_key":  b64bytes(32, 0x07),
	}
	for k, v := range extra {
		body[k] = v
	}
	return mustShare(t, ts, owner, noteID, body)
}

func TestSharedWithMeRequiresAuth(t *testing.T) {
	ts, _ := newTestServer(t)
	if code, _ := call(t, ts, "GET", "/shared-with-me", nil, ""); code != http.StatusUnauthorized {
		t.Errorf("got %d, want 401", code)
	}
	if code, _ := call(t, ts, "GET", "/notes/abc/shares", nil, ""); code != http.StatusUnauthorized {
		t.Errorf("got %d, want 401", code)
	}
}

func TestSharedWithMe(t *testing.T) {
	ts, s := newTestServer(t)
	alice := userToken(t, ts, "alice")
	bob := userToken(t, ts, "bob")
	carol := userToken(t, ts, "carol")
	noteID := uploadNote(t, ts, alice, "a.txt", 40)

	if got := sharedWithMe(t, ts, bob); len(got) != 0 {
		t.Fatalf("ban dau bob khong co share nao, thay %d", len(got))
	}

	s1 := recipientShare(t, ts, alice, noteID, "bob", nil)
	mustShare(t, ts, alice, noteID, nil) // link cong khai: khong thuoc danh sach nay

	got := sharedWithMe(t, ts, bob)
	if len(got) != 1 {
		t.Fatalf("bob phai thay dung 1 share, thay %d: %+v", len(got), got)
	}
	if got[0].ShareID != s1 || got[0].Filename != "a.txt" || got[0].From != "alice" {
		t.Errorf("noi dung sai: %+v", got[0])
	}
	if _, err := time.Parse(time.RFC3339, got[0].ExpiresAt); err != nil {
		t.Errorf("expires_at sai dinh dang: %q", got[0].ExpiresAt)
	}

	if got := sharedWithMe(t, ts, carol); len(got) != 0 {
		t.Errorf("carol khong duoc thay share cua bob: %+v", got)
	}
	if got := sharedWithMe(t, ts, alice); len(got) != 0 {
		t.Errorf("chu so huu khong phai nguoi nhan: %+v", got)
	}

	// Het luot thi bien mat khoi danh sach.
	s2 := recipientShare(t, ts, alice, noteID, "bob", map[string]any{"max_access": 1})
	if got := sharedWithMe(t, ts, bob); len(got) != 2 {
		t.Fatalf("sau khi tao s2 bob phai thay 2, thay %d", len(got))
	}
	if code, _ := getShare(t, ts, s2, bob); code != http.StatusOK {
		t.Fatalf("bob mo s2: got %d", code)
	}
	if got := sharedWithMe(t, ts, bob); len(got) != 1 || got[0].ShareID != s1 {
		t.Errorf("s2 het luot phai bien mat: %+v", got)
	}

	// Het han thi bien mat.
	if _, err := s.db.Exec(`UPDATE shares SET expires_at = ? WHERE id = ?`, isoIn(-time.Minute), s1); err != nil {
		t.Fatal(err)
	}
	if got := sharedWithMe(t, ts, bob); len(got) != 0 {
		t.Errorf("share het han phai bien mat: %+v", got)
	}

	// Thu hoi thi bien mat.
	s3 := recipientShare(t, ts, alice, noteID, "bob", nil)
	if got := sharedWithMe(t, ts, bob); len(got) != 1 {
		t.Fatalf("sau khi tao s3 bob phai thay 1, thay %d", len(got))
	}
	if code, _ := call(t, ts, "DELETE", "/shares/"+s3, nil, alice); code != http.StatusNoContent {
		t.Fatalf("thu hoi s3: got %d", code)
	}
	if got := sharedWithMe(t, ts, bob); len(got) != 0 {
		t.Errorf("share bi thu hoi phai bien mat: %+v", got)
	}
}

func TestListSharesOfNote(t *testing.T) {
	ts, _ := newTestServer(t)
	alice := userToken(t, ts, "alice")
	bob := userToken(t, ts, "bob")
	noteID := uploadNote(t, ts, alice, "a.txt", 40)
	emptyNote := uploadNote(t, ts, alice, "empty.txt", 40)

	list := func(token, id string) (int, []byte, []api.ShareInfo) {
		code, body := call(t, ts, "GET", "/notes/"+id+"/shares", nil, token)
		var res api.ShareListResponse
		if code == http.StatusOK {
			if err := json.Unmarshal(body, &res); err != nil {
				t.Fatal(err)
			}
		}
		return code, body, res.Shares
	}

	// Ghi chu chua co share: phai la mang rong.
	code, body, shares := list(alice, emptyNote)
	if code != http.StatusOK || shares == nil || len(shares) != 0 {
		t.Fatalf("ghi chu chua co share: %d %s", code, body)
	}

	pub := mustShare(t, ts, alice, noteID, map[string]any{"max_access": 2})
	rec := recipientShare(t, ts, alice, noteID, "bob", nil)

	code, body, shares = list(alice, noteID)
	if code != http.StatusOK || len(shares) != 2 {
		t.Fatalf("mong doi 2 share: %d %s", code, body)
	}
	by := map[string]api.ShareInfo{}
	for _, sh := range shares {
		by[sh.ShareID] = sh
	}
	p, r := by[pub], by[rec]
	if p.MaxAccess == nil || *p.MaxAccess != 2 || p.Recipient != nil || p.Revoked || p.AccessCount != 0 {
		t.Errorf("share cong khai sai: %+v", p)
	}
	if r.MaxAccess != nil || r.Recipient == nil || *r.Recipient != "bob" || r.Revoked {
		t.Errorf("share cho bob sai: %+v", r)
	}
	if !strings.Contains(string(body), `"max_access":null`) || !strings.Contains(string(body), `"recipient":null`) {
		t.Errorf("truong khong co gia tri phai la null: %s", body)
	}

	// Mo link mot lan => access_count tang; thu hoi => revoked = true.
	getShare(t, ts, pub, "")
	call(t, ts, "DELETE", "/shares/"+pub, nil, alice)
	_, _, shares = list(alice, noteID)
	for _, sh := range shares {
		if sh.ShareID == pub && (sh.AccessCount != 1 || !sh.Revoked) {
			t.Errorf("sau khi mo 1 lan va thu hoi: %+v", sh)
		}
	}

	// Nguoi khac va ghi chu khong ton tai deu 404.
	if code, _, _ := list(bob, noteID); code != http.StatusNotFound {
		t.Errorf("bob xem share cua ghi chu cua alice: got %d, want 404", code)
	}
	if code, _, _ := list(alice, "khongtontai"); code != http.StatusNotFound {
		t.Errorf("ghi chu khong ton tai: got %d, want 404", code)
	}
}
