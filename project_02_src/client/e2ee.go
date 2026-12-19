package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"securenote/api"
	"securenote/crypto"
)

// fetchRecipientKey lấy public key X25519 của người nhận từ server.
func fetchRecipientKey(to string) ([]byte, error) {
	var pk api.PubKeyResponse
	if err := doAuthed("GET", "/users/"+url.PathEscape(to)+"/pubkey", nil, &pk); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return nil, fmt.Errorf("user %q not found or has not registered an E2EE key yet (they must run `client keygen`)", to)
		}
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(pk.PublicKey)
	if err != nil || len(key) != crypto.PublicKeySize {
		return nil, errors.New("server returned an invalid public key")
	}
	if pk.Username != to {
		return nil, errors.New("server returned a key for a different user")
	}
	return key, nil
}

// createE2EEShare bọc khóa ghi chú cho người nhận (X25519 + HKDF + AES-GCM) rồi tạo share
// có recipient. Khóa phiên và khóa riêng tạm bị hủy ngay trong crypto.WrapKeyForRecipient.
func createE2EEShare(noteID, filename string, fileKey, recipientPub []byte, to string, exp time.Time, maxAccess int) error {
	ephPub, wrapped, err := crypto.WrapKeyForRecipient(recipientPub, fileKey, to, filename)
	if err != nil {
		return err
	}

	var res shareResponse
	err = doAuthed("POST", "/notes/"+url.PathEscape(noteID)+"/shares", shareRequest{
		ExpiresAt:           exp.Format(time.RFC3339),
		MaxAccess:           maxAccess,
		Recipient:           to,
		RecipientWrappedKey: enc(wrapped),
		EphemeralPublicKey:  enc(ephPub),
	}, &res)
	if err != nil {
		return notFoundAs(err)
	}

	shownExp := res.ExpiresAt
	if t, err := time.Parse(time.RFC3339, res.ExpiresAt); err == nil {
		shownExp = t.Local().Format("2006-01-02 15:04:05")
	}
	limits := "unlimited accesses"
	if maxAccess > 0 {
		limits = fmt.Sprintf("max %d accesses", maxAccess)
	}
	fmt.Fprintf(stdout, "Shared with %s, end-to-end encrypted (expires %s, %s).\n", to, shownExp, limits)
	fmt.Fprintf(stdout, "Recipient key fingerprint: %s\n", crypto.Fingerprint(recipientPub))
	fmt.Fprintf(stdout, "Check this fingerprint with %s over a channel you trust: the server could swap keys.\n", to)
	fmt.Fprintf(stdout, "%s can open it with: client open %s\n", to, res.ShareID)
	fmt.Fprintf(stdout, "Revoke it with: client unshare %s\n", res.ShareID)
	return nil
}

// cmdInbox liệt kê các ghi chú đã được chia sẻ riêng cho mình.
func cmdInbox(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: client inbox")
	}
	var res api.SharedWithMeResponse
	if err := doAuthed("GET", "/shared-with-me", nil, &res); err != nil {
		return err
	}
	if len(res.Shares) == 0 {
		fmt.Fprintln(stdout, "No notes shared with you.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SHARE ID\tFILE\tFROM\tEXPIRES")
	for _, it := range res.Shares {
		exp := it.ExpiresAt
		if t, err := time.Parse(time.RFC3339, it.ExpiresAt); err == nil {
			exp = t.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.ShareID, it.Filename, it.From, exp)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "\nOpen one with: client open <share_id>")
	return nil
}

// openE2EE mở share E2EE gửi riêng cho mình. Thứ tự các bước được chọn để một lỗi của
// người dùng (gõ sai id, sai mật khẩu, thiếu khóa) không tiêu tốn lượt truy cập của share:
// kiểm tra hộp thư -> mở khóa riêng bằng mật khẩu -> chỉ sau đó mới tải dữ liệu (tính 1 lượt).
func openE2EE(shareID, out string, force bool) error {
	if shareID == "" {
		return errors.New("share id must not be empty")
	}
	sess, err := activeSession()
	if err != nil {
		return err
	}

	var inbox api.SharedWithMeResponse
	if err := doAuthed("GET", "/shared-with-me", nil, &inbox); err != nil {
		return err
	}
	found := false
	for _, it := range inbox.Shares {
		if it.ShareID == shareID {
			found = true
			break
		}
	}
	if !found {
		return errors.New("share not found in your inbox: it may be expired, revoked, out of accesses, or shared with someone else (see `client inbox`)")
	}

	kf, err := loadKeyFile(sess.Username)
	if err != nil {
		if errors.Is(err, ErrNoKey) {
			return errors.New("no E2EE key on this machine: this note was encrypted for the key you registered, so open it on the machine where you ran `client keygen`")
		}
		return err
	}
	salt, err := base64.StdEncoding.DecodeString(sess.KDFSalt)
	if err != nil {
		return errors.New("bad kdf_salt in session: please login again")
	}
	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	priv, err := kf.unlock(password, salt)
	if err != nil {
		return err
	}

	var shared sharedNote
	if err := doAuthed("GET", "/s/"+url.PathEscape(shareID), nil, &shared); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			switch ae.Status {
			case http.StatusNotFound:
				return errors.New("share not found")
			case http.StatusGone:
				return errors.New("this share has expired, was revoked, or reached its access limit")
			case http.StatusForbidden:
				return errors.New("this share was made for a different user")
			}
		}
		return err
	}
	if shared.EphemeralPublicKey == "" || shared.RecipientWrappedKey == "" {
		return errors.New("this share is not end-to-end encrypted for you: public links need the full link, with the key after '#'")
	}

	ephPub, e1 := base64.StdEncoding.DecodeString(shared.EphemeralPublicKey)
	wrapped, e2 := base64.StdEncoding.DecodeString(shared.RecipientWrappedKey)
	ciphertext, e3 := base64.StdEncoding.DecodeString(shared.Ciphertext)
	nonce, e4 := base64.StdEncoding.DecodeString(shared.Nonce)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return errors.New("server returned malformed note data")
	}

	fileKey, err := crypto.UnwrapKeyFromSender(priv, ephPub, wrapped, sess.Username, shared.Filename)
	if err != nil {
		return errors.New("cannot unwrap the note key: the data was tampered with, or it was not encrypted for your key")
	}
	defer crypto.Wipe(fileKey)

	plaintext, err := crypto.Open(fileKey, nonce, ciphertext, crypto.NoteAAD(shared.Filename))
	if err != nil {
		return errors.New("cannot decrypt: the note is corrupted or was tampered with (authentication failed)")
	}
	defer crypto.Wipe(plaintext)

	dest := out
	if dest == "" {
		dest = safeFilename(shared.Filename)
	} else if st, err := os.Stat(dest); err == nil && st.IsDir() {
		dest = filepath.Join(dest, safeFilename(shared.Filename))
	}
	if err := writeOutput(dest, plaintext, force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Saved %s (%s)\n", dest, humanSize(int64(len(plaintext))))
	return nil
}
