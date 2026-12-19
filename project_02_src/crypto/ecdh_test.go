package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Vector kiểm thử trong RFC 7748 mục 6.1: chứng tỏ đang dùng X25519 chuẩn.
func TestX25519RFC7748Vector(t *testing.T) {
	alicePriv := mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	alicePub := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	bobPub := mustHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	wantShared := mustHex(t, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	priv, err := ParsePrivateKey(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), alicePub) {
		t.Error("public key dan xuat tu khoa rieng khong khop vector")
	}
	peer, err := ParsePublicKey(bobPub)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, wantShared) {
		t.Errorf("bi mat chung = %x, mong doi %x", shared, wantShared)
	}
}

func TestWrapUnwrapForRecipient(t *testing.T) {
	recipient, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rpub := recipient.PublicKey().Bytes()
	fileKey := mustKey(t)

	ephPub, wrapped, err := WrapKeyForRecipient(rpub, fileKey, "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(ephPub) != PublicKeySize {
		t.Errorf("khoa cong khai tam dai %d, mong doi %d", len(ephPub), PublicKeySize)
	}
	if len(wrapped) != NonceSize+KeySize+TagSize {
		t.Errorf("wrapped_key dai %d, mong doi %d", len(wrapped), NonceSize+KeySize+TagSize)
	}
	if bytes.Contains(wrapped, fileKey) {
		t.Error("wrapped_key chua khoa ghi chu ro")
	}

	got, err := UnwrapKeyFromSender(recipient, ephPub, wrapped, "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fileKey) {
		t.Error("khoa mo ra khac khoa goc")
	}
}

func TestEphemeralKeyIsFreshEachTime(t *testing.T) {
	recipient, _ := GenerateKeyPair()
	rpub := recipient.PublicKey().Bytes()
	fileKey := mustKey(t)

	e1, w1, err := WrapKeyForRecipient(rpub, fileKey, "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	e2, w2, err := WrapKeyForRecipient(rpub, fileKey, "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(e1, e2) || bytes.Equal(w1, w2) {
		t.Error("moi lan chia se phai dung khoa tam va khoa phien moi")
	}
}

func TestOnlyTheRecipientCanUnwrap(t *testing.T) {
	bob, _ := GenerateKeyPair()
	carol, _ := GenerateKeyPair()
	fileKey := mustKey(t)

	ephPub, wrapped, err := WrapKeyForRecipient(bob.PublicKey().Bytes(), fileKey, "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapKeyFromSender(carol, ephPub, wrapped, "bob", "a.txt"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("nguoi khac mo duoc khoa: %v", err)
	}
	// Đổi tên người nhận hoặc tên file trong AAD cũng phải thất bại.
	if _, err := UnwrapKeyFromSender(bob, ephPub, wrapped, "carol", "a.txt"); !errors.Is(err, ErrDecrypt) {
		t.Error("doi ten nguoi nhan ma van mo duoc")
	}
	if _, err := UnwrapKeyFromSender(bob, ephPub, wrapped, "bob", "b.txt"); !errors.Is(err, ErrDecrypt) {
		t.Error("doi ten file ma van mo duoc")
	}
}

func TestUnwrapDetectsTampering(t *testing.T) {
	bob, _ := GenerateKeyPair()
	ephPub, wrapped, err := WrapKeyForRecipient(bob.PublicKey().Bytes(), mustKey(t), "bob", "a.txt")
	if err != nil {
		t.Fatal(err)
	}

	for i := range wrapped {
		bad := bytes.Clone(wrapped)
		bad[i] ^= 1
		if _, err := UnwrapKeyFromSender(bob, ephPub, bad, "bob", "a.txt"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("sua byte %d cua wrapped_key ma khong bi phat hien: %v", i, err)
		}
	}
	for i := range ephPub {
		bad := bytes.Clone(ephPub)
		bad[i] ^= 1
		if _, err := UnwrapKeyFromSender(bob, bad, wrapped, "bob", "a.txt"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("sua byte %d cua khoa tam ma khong bi phat hien: %v", i, err)
		}
	}
}

func TestUnwrapRejectsMalformedInput(t *testing.T) {
	bob, _ := GenerateKeyPair()
	ephPub, wrapped, _ := WrapKeyForRecipient(bob.PublicKey().Bytes(), mustKey(t), "bob", "a.txt")

	cases := map[string]struct{ eph, wrapped []byte }{
		"wrapped bi cat ngan":        {ephPub, wrapped[:20]},
		"wrapped rong":               {ephPub, nil},
		"khoa tam sai do dai":        {ephPub[:16], wrapped},
		"khoa tam rong":              {nil, wrapped},
		"khoa tam toan 0 (bac thap)": {make([]byte, 32), wrapped},
	}
	for name, c := range cases {
		if _, err := UnwrapKeyFromSender(bob, c.eph, c.wrapped, "bob", "a.txt"); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: mong doi ErrDecrypt, nhan duoc %v", name, err)
		}
	}
}

func TestWrapRejectsBadRecipientKey(t *testing.T) {
	fileKey := mustKey(t)
	if _, _, err := WrapKeyForRecipient([]byte("ngan"), fileKey, "bob", "a.txt"); err == nil {
		t.Error("public key sai do dai phai bi tu choi")
	}
	if _, _, err := WrapKeyForRecipient(make([]byte, 32), fileKey, "bob", "a.txt"); err == nil {
		t.Error("public key bac thap (toan 0) phai bi tu choi")
	}
	bob, _ := GenerateKeyPair()
	if _, _, err := WrapKeyForRecipient(bob.PublicKey().Bytes(), []byte("khong-du-32-byte"), "bob", "a.txt"); err == nil {
		t.Error("khoa ghi chu sai do dai phai bi tu choi")
	}
}

func TestDeriveSubKey(t *testing.T) {
	master := bytes.Repeat([]byte{5}, KeySize)
	a1, err := DeriveSubKey(master, "a")
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := DeriveSubKey(master, "a")
	b, _ := DeriveSubKey(master, "b")
	if len(a1) != KeySize || !bytes.Equal(a1, a2) {
		t.Error("cung khoa chinh va muc dich phai cho cung khoa con 32 byte")
	}
	if bytes.Equal(a1, b) {
		t.Error("khac muc dich phai cho khoa con khac")
	}
	if bytes.Equal(a1, master) {
		t.Error("khoa con khong duoc trung khoa chinh")
	}
}

func TestFingerprint(t *testing.T) {
	a, _ := GenerateKeyPair()
	b, _ := GenerateKeyPair()
	fa := Fingerprint(a.PublicKey().Bytes())

	if fa != Fingerprint(a.PublicKey().Bytes()) {
		t.Error("fingerprint phai on dinh")
	}
	if fa == Fingerprint(b.PublicKey().Bytes()) {
		t.Error("hai khoa khac nhau phai co fingerprint khac nhau")
	}
	groups := strings.Split(fa, " ")
	if len(groups) != 8 {
		t.Fatalf("fingerprint %q phai co 8 nhom", fa)
	}
	for _, g := range groups {
		if len(g) != 4 {
			t.Errorf("nhom %q khong dai 4 ky tu", g)
		}
	}
}

func TestSealOpenPrivateKey(t *testing.T) {
	priv, _ := GenerateKeyPair()
	pub := priv.PublicKey().Bytes()
	wrapKey := mustKey(t)

	nonce, sealed, err := SealPrivateKey(wrapKey, priv, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, priv.Bytes()) {
		t.Error("khoa rieng luu tren dia o dang ro")
	}
	if len(sealed) != KeySize+TagSize {
		t.Errorf("khoa rieng da ma hoa dai %d, mong doi %d", len(sealed), KeySize+TagSize)
	}

	got, err := OpenPrivateKey(wrapKey, nonce, sealed, "bob", pub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), priv.Bytes()) {
		t.Error("khoa rieng mo ra khac khoa goc")
	}

	other, _ := GenerateKeyPair()
	cases := map[string]func() error{
		"sai khoa boc (sai mat khau)": func() error {
			_, err := OpenPrivateKey(mustKey(t), nonce, sealed, "bob", pub)
			return err
		},
		"sai username": func() error {
			_, err := OpenPrivateKey(wrapKey, nonce, sealed, "carol", pub)
			return err
		},
		"public key bi danh trao": func() error {
			_, err := OpenPrivateKey(wrapKey, nonce, sealed, "bob", other.PublicKey().Bytes())
			return err
		},
		"du lieu bi sua": func() error {
			bad := bytes.Clone(sealed)
			bad[0] ^= 1
			_, err := OpenPrivateKey(wrapKey, nonce, bad, "bob", pub)
			return err
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: mong doi ErrDecrypt, nhan duoc %v", name, err)
		}
	}
}
