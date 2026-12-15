package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func mustKey(t *testing.T) []byte {
	t.Helper()
	k, err := NewFileKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpenRoundTrip(t *testing.T) {
	key := mustKey(t)
	msg := []byte("ghi chu bi mat")
	aad := NoteAAD("a.txt")

	nonce, ct, err := Seal(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(nonce) != NonceSize {
		t.Errorf("nonce dai %d, mong doi %d", len(nonce), NonceSize)
	}
	if len(ct) != len(msg)+TagSize {
		t.Errorf("ciphertext dai %d, mong doi %d", len(ct), len(msg)+TagSize)
	}
	if bytes.Contains(ct, msg) {
		t.Error("ciphertext chua ban ro")
	}

	got, err := Open(key, nonce, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("giai ma ra %q, mong doi %q", got, msg)
	}
}

func TestSealEmptyPlaintext(t *testing.T) {
	key := mustKey(t)
	nonce, ct, err := Seal(key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != TagSize {
		t.Errorf("file rong phai cho ciphertext %d byte, nhan duoc %d", TagSize, len(ct))
	}
	got, err := Open(key, nonce, ct, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("giai ma file rong: %v, %q", err, got)
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	key := mustKey(t)
	aad := NoteAAD("a.txt")
	nonce, ct, err := Seal(key, []byte("noi dung"), aad)
	if err != nil {
		t.Fatal(err)
	}

	// Sửa từng byte của ciphertext (kể cả tag): đều phải thất bại.
	for i := range ct {
		bad := bytes.Clone(ct)
		bad[i] ^= 0x01
		if _, err := Open(key, nonce, bad, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("sua byte %d ma khong bi phat hien: %v", i, err)
		}
	}

	badNonce := bytes.Clone(nonce)
	badNonce[0] ^= 0x01
	if _, err := Open(key, badNonce, ct, aad); !errors.Is(err, ErrDecrypt) {
		t.Error("sua nonce ma khong bi phat hien")
	}

	if _, err := Open(key, nonce, ct, NoteAAD("b.txt")); !errors.Is(err, ErrDecrypt) {
		t.Error("doi ten file (AAD) ma khong bi phat hien")
	}

	if _, err := Open(mustKey(t), nonce, ct, aad); !errors.Is(err, ErrDecrypt) {
		t.Error("giai ma bang khoa khac phai that bai")
	}

	if _, err := Open(key, nonce[:5], ct, aad); err == nil {
		t.Error("nonce sai do dai phai bi tu choi")
	}
	if _, err := Open(key, nonce, ct[:5], aad); !errors.Is(err, ErrDecrypt) {
		t.Error("ciphertext bi cat ngan phai that bai")
	}
}

func TestSealRejectsBadKeyLength(t *testing.T) {
	if _, _, err := Seal(make([]byte, 16), []byte("x"), nil); err == nil {
		t.Error("khoa 16 byte phai bi tu choi (chi dung AES-256)")
	}
}

func TestNonceIsFreshEachTime(t *testing.T) {
	key := mustKey(t)
	n1, c1, _ := Seal(key, []byte("cung noi dung"), nil)
	n2, c2, _ := Seal(key, []byte("cung noi dung"), nil)
	if bytes.Equal(n1, n2) || bytes.Equal(c1, c2) {
		t.Error("hai lan ma hoa cung khoa, cung noi dung phai cho nonce va ciphertext khac nhau")
	}
}

func TestNewFileKeyIsRandom(t *testing.T) {
	a, b := mustKey(t), mustKey(t)
	if len(a) != KeySize || bytes.Equal(a, b) {
		t.Error("moi ghi chu phai co khoa rieng, ngau nhien")
	}
}

func TestDeriveWrapKey(t *testing.T) {
	salt1 := bytes.Repeat([]byte{1}, KDFSaltSize)
	salt2 := bytes.Repeat([]byte{2}, KDFSaltSize)

	k1, err := DeriveWrapKey("matkhau12345", salt1)
	if err != nil {
		t.Fatal(err)
	}
	k1again, _ := DeriveWrapKey("matkhau12345", salt1)
	if !bytes.Equal(k1, k1again) {
		t.Error("cung mat khau va salt phai cho cung khoa")
	}
	if len(k1) != KeySize {
		t.Errorf("khoa boc dai %d, mong doi %d", len(k1), KeySize)
	}
	if k2, _ := DeriveWrapKey("matkhau12345", salt2); bytes.Equal(k1, k2) {
		t.Error("khac salt phai cho khoa khac")
	}
	if k3, _ := DeriveWrapKey("matkhau54321", salt1); bytes.Equal(k1, k3) {
		t.Error("khac mat khau phai cho khoa khac")
	}
	if _, err := DeriveWrapKey("matkhau12345", salt1[:8]); err == nil {
		t.Error("salt sai do dai phai bi tu choi")
	}
}

func TestWrapUnwrap(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, KDFSaltSize)
	wrapKey, _ := DeriveWrapKey("matkhau12345", salt)
	fileKey := mustKey(t)

	nonce, wrapped, err := WrapKey(wrapKey, fileKey, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != KeySize+TagSize {
		t.Errorf("khoa da boc dai %d, mong doi %d", len(wrapped), KeySize+TagSize)
	}
	if bytes.Contains(wrapped, fileKey) {
		t.Error("khoa da boc chua khoa ro")
	}

	got, err := UnwrapKey(wrapKey, nonce, wrapped, "alice")
	if err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("mo khoa boc: %v", err)
	}

	// Sai mật khẩu -> khóa bọc khác -> thất bại.
	wrongKey, _ := DeriveWrapKey("matkhau-sai-1", salt)
	if _, err := UnwrapKey(wrongKey, nonce, wrapped, "alice"); !errors.Is(err, ErrDecrypt) {
		t.Error("sai mat khau phai khong mo duoc khoa")
	}
	// Khóa bọc gắn với username.
	if _, err := UnwrapKey(wrapKey, nonce, wrapped, "bob"); !errors.Is(err, ErrDecrypt) {
		t.Error("khoa boc cua alice khong duoc mo duoi ten bob")
	}
}

func TestWipe(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	Wipe(b)
	if !bytes.Equal(b, make([]byte, 4)) {
		t.Errorf("Wipe khong xoa het: %v", b)
	}
}
