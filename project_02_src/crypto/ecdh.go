package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Mã hóa đầu-cuối (E2EE) khi chia sẻ ghi chú cho một người dùng cụ thể:
//
//	Người gửi:  sinh cặp khóa X25519 TẠM (ephemeral)
//	            bí mật chung = X25519(khóa riêng tạm, public key người nhận)
//	            khóa phiên   = HKDF-SHA256(bí mật chung, salt = ephPub||recipientPub)
//	            wrapped_key  = nonce || AES-256-GCM(khóa phiên, khóa ghi chú)
//	            rồi hủy khóa phiên và khóa riêng tạm; chỉ gửi ephPub và wrapped_key.
//	Người nhận: X25519(khóa riêng của mình, ephPub) -> cùng bí mật chung -> cùng khóa phiên
//	            -> mở wrapped_key.
//
// Server chỉ thấy ephPub (khóa công khai) và wrapped_key, không đủ để tính ra khóa ghi chú.

const (
	// PublicKeySize là độ dài public key X25519.
	PublicKeySize = 32

	sessionInfo = "securenote/e2ee/session/v1"
	subKeyInfo  = "securenote/subkey/v1/"
)

var curve = ecdh.X25519()

// GenerateKeyPair sinh cặp khóa X25519 mới.
func GenerateKeyPair() (*ecdh.PrivateKey, error) {
	return curve.GenerateKey(rand.Reader)
}

// ParsePrivateKey đọc khóa riêng X25519 (32 byte).
func ParsePrivateKey(b []byte) (*ecdh.PrivateKey, error) {
	return curve.NewPrivateKey(b)
}

// ParsePublicKey đọc public key X25519 (32 byte).
func ParsePublicKey(b []byte) (*ecdh.PublicKey, error) {
	return curve.NewPublicKey(b)
}

// Fingerprint là dấu vân tay ngắn của một public key (128 bit đầu của SHA-256, chia nhóm 4 ký tự hex)
// để hai người đối chiếu qua kênh tin cậy, phát hiện server đánh tráo khóa.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	h := hex.EncodeToString(sum[:16])
	groups := make([]string, 0, len(h)/4)
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}

// E2EEWrapAAD gắn khóa đã bọc với người nhận và tên file.
func E2EEWrapAAD(recipient, filename string) []byte {
	return []byte("securenote/e2ee-wrap/v1\x00" + recipient + "\x00" + filename)
}

// deriveSessionKey tính khóa phiên 32 byte từ bí mật chung X25519 bằng HKDF-SHA256.
// salt gắn cả hai public key vào khóa phiên.
func deriveSessionKey(priv *ecdh.PrivateKey, peer *ecdh.PublicKey, ephPub, recipientPub []byte) ([]byte, error) {
	secret, err := priv.ECDH(peer) // lỗi nếu peer là điểm bậc thấp (bí mật chung toàn 0)
	if err != nil {
		return nil, err
	}
	defer Wipe(secret)

	salt := make([]byte, 0, len(ephPub)+len(recipientPub))
	salt = append(salt, ephPub...)
	salt = append(salt, recipientPub...)
	return hkdf.Key(sha256.New, secret, salt, sessionInfo, KeySize)
}

// WrapKeyForRecipient bọc khóa ghi chú cho một người nhận. Trả về public key tạm và
// wrapped_key = nonce(12) || ciphertext(32) || tag(16) = 60 byte.
// Khóa phiên bị xóa ngay sau khi dùng; khóa riêng tạm không được lưu ở đâu cả.
func WrapKeyForRecipient(recipientPub, fileKey []byte, recipient, filename string) (ephemeralPub, wrapped []byte, err error) {
	if len(fileKey) != KeySize {
		return nil, nil, fmt.Errorf("note key must be %d bytes", KeySize)
	}
	rpub, err := ParsePublicKey(recipientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid recipient public key: %w", err)
	}
	eph, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	ephemeralPub = eph.PublicKey().Bytes()

	sessionKey, err := deriveSessionKey(eph, rpub, ephemeralPub, recipientPub)
	if err != nil {
		return nil, nil, err
	}
	defer Wipe(sessionKey)

	nonce, ct, err := Seal(sessionKey, fileKey, E2EEWrapAAD(recipient, filename))
	if err != nil {
		return nil, nil, err
	}
	wrapped = make([]byte, 0, len(nonce)+len(ct))
	wrapped = append(wrapped, nonce...)
	wrapped = append(wrapped, ct...)
	return ephemeralPub, wrapped, nil
}

// UnwrapKeyFromSender mở khóa ghi chú bằng khóa riêng của người nhận. Mọi lỗi (sai người nhận,
// dữ liệu bị sửa, khóa công khai tạm không hợp lệ) đều trả ErrDecrypt.
func UnwrapKeyFromSender(recipientPriv *ecdh.PrivateKey, ephemeralPub, wrapped []byte, recipient, filename string) ([]byte, error) {
	if len(wrapped) < NonceSize+TagSize {
		return nil, ErrDecrypt
	}
	epub, err := ParsePublicKey(ephemeralPub)
	if err != nil {
		return nil, ErrDecrypt
	}
	sessionKey, err := deriveSessionKey(recipientPriv, epub, ephemeralPub, recipientPriv.PublicKey().Bytes())
	if err != nil {
		return nil, ErrDecrypt
	}
	defer Wipe(sessionKey)
	return Open(sessionKey, wrapped[:NonceSize], wrapped[NonceSize:], E2EEWrapAAD(recipient, filename))
}

// DeriveSubKey dẫn xuất khóa con theo mục đích (tách miền sử dụng) từ một khóa chính,
// để cùng một khóa bọc không bị dùng trực tiếp cho nhiều việc khác nhau.
func DeriveSubKey(master []byte, purpose string) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, subKeyInfo+purpose, KeySize)
}

func privateKeyAAD(username string, pub []byte) []byte {
	aad := []byte("securenote/x25519-priv/v1\x00" + username + "\x00")
	return append(aad, pub...)
}

// SealPrivateKey mã hóa khóa riêng X25519 để lưu trên đĩa, bằng khóa con của khóa bọc
// (dẫn xuất từ mật khẩu). AAD gắn với username và public key tương ứng.
func SealPrivateKey(wrapKey []byte, priv *ecdh.PrivateKey, username string) (nonce, sealed []byte, err error) {
	sub, err := DeriveSubKey(wrapKey, "x25519-private-key")
	if err != nil {
		return nil, nil, err
	}
	defer Wipe(sub)
	raw := priv.Bytes()
	defer Wipe(raw)
	return Seal(sub, raw, privateKeyAAD(username, priv.PublicKey().Bytes()))
}

// OpenPrivateKey giải mã khóa riêng đã lưu. Sai mật khẩu, file bị sửa hoặc public key không
// khớp đều trả ErrDecrypt.
func OpenPrivateKey(wrapKey, nonce, sealed []byte, username string, pub []byte) (*ecdh.PrivateKey, error) {
	sub, err := DeriveSubKey(wrapKey, "x25519-private-key")
	if err != nil {
		return nil, err
	}
	defer Wipe(sub)

	raw, err := Open(sub, nonce, sealed, privateKeyAAD(username, pub))
	if err != nil {
		return nil, err
	}
	defer Wipe(raw)

	priv, err := ParsePrivateKey(raw)
	if err != nil || !bytes.Equal(priv.PublicKey().Bytes(), pub) {
		return nil, ErrDecrypt
	}
	return priv, nil
}
