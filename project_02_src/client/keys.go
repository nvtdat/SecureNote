package main

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"securenote/api"
	"securenote/crypto"
)

var ErrNoKey = errors.New("no E2EE key on this machine: run `client keygen` first")

// keyFile là file lưu cặp khóa X25519 của một người dùng: public key để rõ,
// khóa riêng được mã hóa bằng khóa con dẫn xuất từ mật khẩu (xem crypto.SealPrivateKey).
type keyFile struct {
	Username            string `json:"username"`
	PublicKey           string `json:"public_key"`            // base64
	Nonce               string `json:"nonce"`                 // base64
	EncryptedPrivateKey string `json:"encrypted_private_key"` // base64
}

// keyPath: cùng thư mục với session, mỗi người dùng một file (x25519-<username>.json).
func keyPath(username string) (string, error) {
	p, err := sessionPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "x25519-"+username+".json"), nil
}

func saveKeyFile(kf *keyFile) error {
	p, err := keyPath(kf.Username)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func loadKeyFile(username string) (*keyFile, error) {
	p, err := keyPath(username)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil || kf.Username != username {
		return nil, errors.New("key file is corrupted")
	}
	if pub, err := base64.StdEncoding.DecodeString(kf.PublicKey); err != nil || len(pub) != crypto.PublicKeySize {
		return nil, errors.New("key file is corrupted")
	}
	return &kf, nil
}

func (kf *keyFile) publicKeyBytes() []byte {
	b, _ := base64.StdEncoding.DecodeString(kf.PublicKey)
	return b
}

// unlock giải mã khóa riêng bằng mật khẩu. Sai mật khẩu hoặc file bị sửa đều trả lỗi.
func (kf *keyFile) unlock(password string, kdfSalt []byte) (*ecdh.PrivateKey, error) {
	wrapKey, err := crypto.DeriveWrapKey(password, kdfSalt)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(wrapKey)

	nonce, e1 := base64.StdEncoding.DecodeString(kf.Nonce)
	sealed, e2 := base64.StdEncoding.DecodeString(kf.EncryptedPrivateKey)
	if e1 != nil || e2 != nil {
		return nil, errors.New("key file is corrupted")
	}
	priv, err := crypto.OpenPrivateKey(wrapKey, nonce, sealed, kf.Username, kf.publicKeyBytes())
	if err != nil {
		return nil, errors.New("cannot unlock your private key: wrong password, or the key file was modified")
	}
	return priv, nil
}

// verifyPassword xác minh mật khẩu với server (đăng nhập lại) và làm mới session.
// Cần thiết trước khi tạo thứ gì được bảo vệ bằng mật khẩu: gõ sai mà vẫn tiếp tục thì
// dữ liệu đó sẽ không bao giờ mở lại được.
func verifyPassword(sess *Session, password string) (*Session, error) {
	fresh, err := Login(sess.Username, password)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			return nil, errors.New("wrong password")
		}
		return nil, err
	}
	_ = SaveSession(fresh)
	return fresh, nil
}

func createKeyFile(sess *Session) (*keyFile, error) {
	password, err := readPassword("Password (protects your private key): ")
	if err != nil {
		return nil, err
	}
	fresh, err := verifyPassword(sess, password)
	if err != nil {
		return nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(fresh.KDFSalt)
	if err != nil {
		return nil, errors.New("bad kdf_salt from server")
	}
	wrapKey, err := crypto.DeriveWrapKey(password, salt)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(wrapKey)

	priv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	nonce, sealed, err := crypto.SealPrivateKey(wrapKey, priv, fresh.Username)
	if err != nil {
		return nil, err
	}
	kf := &keyFile{
		Username:            fresh.Username,
		PublicKey:           enc(priv.PublicKey().Bytes()),
		Nonce:               enc(nonce),
		EncryptedPrivateKey: enc(sealed),
	}
	if err := saveKeyFile(kf); err != nil {
		return nil, err
	}
	return kf, nil
}

// cmdKeygen tạo cặp khóa X25519 (nếu chưa có) và đăng ký public key lên server.
// Chạy lại nhiều lần vẫn an toàn: không đổi khóa, chỉ đăng ký lại public key.
func cmdKeygen(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: client keygen")
	}
	sess, err := activeSession()
	if err != nil {
		return err
	}

	kf, err := loadKeyFile(sess.Username)
	switch {
	case err == nil:
		fmt.Fprintln(stdout, "You already have an E2EE key on this machine.")
	case errors.Is(err, ErrNoKey):
		if kf, err = createKeyFile(sess); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Created a new E2EE key (X25519). The private key is encrypted with your password and never leaves this machine.")
	default:
		return err
	}

	if err := doAuthed("PUT", "/me/pubkey", api.PubKeyRequest{PublicKey: kf.PublicKey}, nil); err != nil {
		return fmt.Errorf("the key is saved locally but registering the public key failed: %w (run `client keygen` again)", err)
	}
	fmt.Fprintf(stdout, "Public key registered. Fingerprint: %s\n", crypto.Fingerprint(kf.publicKeyBytes()))
	fmt.Fprintln(stdout, "Tell people who share notes with you this fingerprint, so they can check the server did not swap your key.")
	return nil
}
