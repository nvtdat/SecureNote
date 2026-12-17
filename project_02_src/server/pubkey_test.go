package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"securenote/api"
)

// Dùng lại: newTestServer, call, userToken, b64bytes.

func putPubKey(t *testing.T, ts *httptest.Server, token, key string) {
	t.Helper()
	code, body := call(t, ts, "PUT", "/me/pubkey", map[string]string{"public_key": key}, token)
	if code != http.StatusOK {
		t.Fatalf("put pubkey: got %d, body %s", code, body)
	}
}

func getPubKey(t *testing.T, ts *httptest.Server, token, username string) (int, api.PubKeyResponse) {
	t.Helper()
	code, body := call(t, ts, "GET", "/users/"+username+"/pubkey", nil, token)
	var res api.PubKeyResponse
	if code == http.StatusOK {
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatal(err)
		}
	}
	return code, res
}

func TestPubKeyEndpointsRequireAuth(t *testing.T) {
	ts, _ := newTestServer(t)
	if code, _ := call(t, ts, "PUT", "/me/pubkey", map[string]string{"public_key": b64bytes(32, 7)}, ""); code != http.StatusUnauthorized {
		t.Errorf("PUT /me/pubkey khong token: got %d, want 401", code)
	}
	if code, _ := call(t, ts, "GET", "/users/alice/pubkey", nil, ""); code != http.StatusUnauthorized {
		t.Errorf("GET pubkey khong token: got %d, want 401", code)
	}
}

func TestPutPubKeyValidation(t *testing.T) {
	ts, _ := newTestServer(t)
	alice := userToken(t, ts, "alice")

	cases := []struct {
		name string
		body any
		want int
	}{
		{"hop le (32 byte)", map[string]string{"public_key": b64bytes(32, 7)}, 200},
		{"khong phai base64", map[string]string{"public_key": "!!!"}, 400},
		{"31 byte", map[string]string{"public_key": b64bytes(31, 7)}, 400},
		{"33 byte", map[string]string{"public_key": b64bytes(33, 7)}, 400},
		{"toan so 0 (diem bac thap)", map[string]string{"public_key": b64bytes(32, 0)}, 400},
		{"rong", map[string]string{"public_key": ""}, 400},
		{"thieu truong", map[string]string{}, 400},
		{"body khong phai JSON", "khong phai json", 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := call(t, ts, "PUT", "/me/pubkey", c.body, alice)
			if code != c.want {
				t.Fatalf("got %d, want %d, body %s", code, c.want, body)
			}
		})
	}
}

func TestGetPubKey(t *testing.T) {
	ts, _ := newTestServer(t)
	alice := userToken(t, ts, "alice")
	bob := userToken(t, ts, "bob")
	userToken(t, ts, "carol") // carol co tai khoan nhung chua dang ky khoa

	keyBob := b64bytes(32, 7)
	putPubKey(t, ts, bob, keyBob)

	code, res := getPubKey(t, ts, alice, "bob")
	if code != http.StatusOK || res.Username != "bob" || res.PublicKey != keyBob {
		t.Errorf("lay khoa cua bob: %d %+v", code, res)
	}
	if code, res := getPubKey(t, ts, alice, "BOB"); code != http.StatusOK || res.PublicKey != keyBob {
		t.Errorf("username viet hoa van phai tim duoc: %d %+v", code, res)
	}

	// "chua dang ky khoa" va "khong co nguoi dung" tra loi giong het nhau.
	c1, b1 := call(t, ts, "GET", "/users/carol/pubkey", nil, alice)
	c2, b2 := call(t, ts, "GET", "/users/khongtontai/pubkey", nil, alice)
	if c1 != http.StatusNotFound || c2 != http.StatusNotFound || string(b1) != string(b2) {
		t.Errorf("carol: (%d %s), khong ton tai: (%d %s)", c1, b1, c2, b2)
	}

	// Thay khoa: lan lay sau phai ra khoa moi.
	keyNew := b64bytes(32, 9)
	putPubKey(t, ts, bob, keyNew)
	if _, res := getPubKey(t, ts, alice, "bob"); res.PublicKey != keyNew {
		t.Errorf("sau khi thay khoa phai tra khoa moi, nhan duoc %q", res.PublicKey)
	}
}
