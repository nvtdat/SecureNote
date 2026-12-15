// Package crypto chứa toàn bộ phần mã hóa chạy ở client của SecureNote.
//
// Thiết kế:
//   - Mỗi ghi chú dùng một khóa AES-256 ngẫu nhiên riêng (file key).
//   - Nội dung được mã hóa bằng AES-256-GCM (vừa bí mật vừa toàn vẹn).
//   - File key được "bọc" (mã hóa) bằng khóa bọc (wrap key) dẫn xuất từ mật khẩu
//     qua Argon2id với kdf_salt do server cấp. Server chỉ thấy khóa đã bọc.
//   - AAD (dữ liệu xác thực kèm theo) gắn ciphertext với tên file và gắn khóa bọc
//     với username, nên server không thể âm thầm đổi tên file hay hoán đổi dữ liệu.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize     = 32 // AES-256
	NonceSize   = 12 // nonce chuẩn của GCM
	TagSize     = 16 // tag xác thực GCM, nằm ở cuối ciphertext
	KDFSaltSize = 16
)

// Tham số Argon2id cho khóa bọc. Cố ý KHÁC tham số server dùng để băm mật khẩu
// (server: t=3, m=64MiB, p=2), đồng thời salt cũng khác (kdf_salt), theo API.md.
const (
	wrapTime    = 4
	wrapMemory  = 64 * 1024 // KiB = 64 MiB
	wrapThreads = 4
)

// ErrDecrypt là lỗi chung cho mọi trường hợp giải mã thất bại (sai khóa, dữ liệu bị sửa,
// sai AAD). Cố ý không phân biệt nguyên nhân.
var ErrDecrypt = errors.New("decryption failed: wrong key or corrupted/tampered data")

// RandomBytes trả về n byte ngẫu nhiên an toàn mật mã.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// NewFileKey sinh khóa AES-256 mới cho một ghi chú.
func NewFileKey() ([]byte, error) {
	return RandomBytes(KeySize)
}

// DeriveWrapKey dẫn xuất khóa bọc 32 byte từ mật khẩu và kdf_salt (16 byte).
func DeriveWrapKey(password string, kdfSalt []byte) ([]byte, error) {
	if len(kdfSalt) != KDFSaltSize {
		return nil, fmt.Errorf("kdf salt must be %d bytes", KDFSaltSize)
	}
	return argon2.IDKey([]byte(password), kdfSalt, wrapTime, wrapMemory, wrapThreads, KeySize), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block) // nonce 12 byte, tag 16 byte
}

// Seal mã hóa plaintext bằng AES-256-GCM với nonce ngẫu nhiên mới.
// Ciphertext trả về đã gồm tag xác thực ở cuối.
func Seal(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = RandomBytes(NonceSize)
	if err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

// Open giải mã và kiểm tra tính toàn vẹn. Mọi lỗi xác thực đều trả ErrDecrypt.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes", NonceSize)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// NoteAAD gắn ciphertext của ghi chú với tên file.
func NoteAAD(filename string) []byte {
	return []byte("securenote/note/v1\x00" + filename)
}

// WrapAAD gắn khóa đã bọc với username của chủ sở hữu.
func WrapAAD(username string) []byte {
	return []byte("securenote/wrapkey/v1\x00" + username)
}

// WrapKey bọc file key bằng wrap key.
func WrapKey(wrapKey, fileKey []byte, username string) (nonce, wrapped []byte, err error) {
	return Seal(wrapKey, fileKey, WrapAAD(username))
}

// UnwrapKey mở file key đã bọc. Sai mật khẩu hoặc dữ liệu bị sửa đều trả ErrDecrypt.
func UnwrapKey(wrapKey, nonce, wrapped []byte, username string) ([]byte, error) {
	return Open(wrapKey, nonce, wrapped, WrapAAD(username))
}

// Wipe ghi đè b bằng số 0 (cố gắng xóa khóa khỏi bộ nhớ sau khi dùng xong).
func Wipe(b []byte) {
	clear(b)
}
