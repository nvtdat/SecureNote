package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"securenote/api"
	"securenote/crypto"
)

// Các kiểu dưới đây theo API.md mục 8 và 9. Để ở client để không đụng vào api/models.go
// (file chung); có thể chuyển sang package api sau.

type shareRequest struct {
	ExpiresAt   string `json:"expires_at"`
	MaxAccess   int    `json:"max_access,omitempty"`
	RequireAuth bool   `json:"require_auth,omitempty"`

	// Chỉ dùng cho share E2EE gửi riêng cho một người.
	Recipient           string `json:"recipient,omitempty"`
	RecipientWrappedKey string `json:"recipient_wrapped_key,omitempty"`
	EphemeralPublicKey  string `json:"ephemeral_public_key,omitempty"`
}

type shareResponse struct {
	ShareID   string `json:"share_id"`
	ExpiresAt string `json:"expires_at"`
}

type sharedNote struct {
	Filename            string `json:"filename"`
	Ciphertext          string `json:"ciphertext"`
	Nonce               string `json:"nonce"`
	EphemeralPublicKey  string `json:"ephemeral_public_key,omitempty"`
	RecipientWrappedKey string `json:"recipient_wrapped_key,omitempty"`
}

const (
	maxShareDuration = 30 * 24 * time.Hour // API.md: tối đa 30 ngày
	defaultShareTime = "24h"
)

// parseShareDuration hiểu "90s", "30m", "2h", "1h30m" và "7d".
func parseShareDuration(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	bad := errors.New("invalid duration: use e.g. 30m, 2h, 7d (between 1s and 30d)")

	var d time.Duration
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 1 || n > 30 {
			return 0, bad
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, bad
		}
	}
	if d < time.Second || d > maxShareDuration {
		return 0, bad
	}
	return d, nil
}

// expiryFor tính thời điểm hết hạn, làm tròn LÊN theo giây (RFC 3339 chỉ có độ phân giải giây,
// làm tròn xuống có thể khiến link ngắn hơn yêu cầu) nhưng không vượt giới hạn 30 ngày của server.
func expiryFor(d time.Duration, now time.Time) time.Time {
	now = now.UTC()
	exp := now.Add(d).Truncate(time.Second).Add(time.Second)
	if limit := now.Add(maxShareDuration); exp.After(limit) {
		exp = limit.Truncate(time.Second)
	}
	return exp
}

// normalizeBase kiểm tra địa chỉ server dùng để ghép link.
func normalizeBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("invalid -base: expected http(s)://host:port")
	}
	return u.Scheme + "://" + u.Host, nil
}

// cmdShare tạo link công khai: mở khóa ghi chú bằng mật khẩu, nhờ server tạo share,
// rồi tự ghép link với khóa nằm sau dấu '#'. Server không bao giờ nhận khóa này.
func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	dur := fs.String("t", defaultShareTime, "how long the link works, e.g. 30m, 2h, 7d (max 30d)")
	maxAccess := fs.Int("n", 0, "maximum number of accesses (0 = unlimited)")
	auth := fs.Bool("auth", false, "require the viewer to be logged in")
	base := fs.String("base", "", "server address to put in the link (default: SN_SERVER)")
	to := fs.String("to", "", "share privately (end-to-end encrypted) with this user instead of making a public link")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: client share [-to user] [-t duration] [-n max_access] [-auth] [-base url] <note_id>")
	}
	id := fs.Arg(0)

	recipient := ""
	if *to != "" {
		if *base != "" || *auth {
			return errors.New("-base and -auth only apply to public links, not to -to")
		}
		recipient = normalizeUsername(*to)
		if msg := validateUsername(recipient); msg != "" {
			return errors.New("invalid -to: " + msg)
		}
	}

	d, err := parseShareDuration(*dur)
	if err != nil {
		return err
	}
	if *maxAccess < 0 {
		return errors.New("-n must be 0 or greater")
	}
	linkBase := serverURL()
	if *base != "" {
		if linkBase, err = normalizeBase(*base); err != nil {
			return err
		}
	}

	sess, err := activeSession()
	if err != nil {
		return err
	}
	if recipient == sess.Username {
		return errors.New("you cannot share a note with yourself: use `client download` instead")
	}
	var note api.NoteResponse
	if err := doAuthed("GET", "/notes/"+url.PathEscape(id), nil, &note); err != nil {
		return notFoundAs(err)
	}
	wrapped, e1 := base64.StdEncoding.DecodeString(note.WrappedKey)
	wrapNonce, e2 := base64.StdEncoding.DecodeString(note.WrapNonce)
	salt, e3 := base64.StdEncoding.DecodeString(sess.KDFSalt)
	if e1 != nil || e2 != nil || e3 != nil {
		return errors.New("server returned malformed note data")
	}

	// Lấy public key người nhận TRƯỚC khi hỏi mật khẩu: nếu họ chưa có khóa thì báo ngay.
	var recipientPub []byte
	if recipient != "" {
		if recipientPub, err = fetchRecipientKey(recipient); err != nil {
			return err
		}
	}

	// Cần khóa ghi chú dạng rõ để đặt vào link, nên phải mở khóa bọc bằng mật khẩu.
	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	wrapKey, err := crypto.DeriveWrapKey(password, salt)
	if err != nil {
		return err
	}
	defer crypto.Wipe(wrapKey)
	fileKey, err := crypto.UnwrapKey(wrapKey, wrapNonce, wrapped, sess.Username)
	if err != nil {
		return errors.New("cannot unlock the note key: wrong password, or the data was tampered with")
	}
	defer crypto.Wipe(fileKey)

	// Share gửi riêng: bọc khóa ghi chú cho người nhận bằng X25519 + HKDF, không tạo link.
	if recipient != "" {
		return createE2EEShare(id, note.Filename, fileKey, recipientPub, recipient,
			expiryFor(d, time.Now()), *maxAccess)
	}

	// Chỉ tạo share SAU khi mật khẩu đúng, tránh để lại share vô dụng.
	exp := expiryFor(d, time.Now())
	var res shareResponse
	err = doAuthed("POST", "/notes/"+url.PathEscape(id)+"/shares", shareRequest{
		ExpiresAt:   exp.Format(time.RFC3339),
		MaxAccess:   *maxAccess,
		RequireAuth: *auth,
	}, &res)
	if err != nil {
		return notFoundAs(err)
	}

	link := linkBase + "/s/" + url.PathEscape(res.ShareID) + "#" + base64.RawURLEncoding.EncodeToString(fileKey)

	shownExp := res.ExpiresAt
	if t, err := time.Parse(time.RFC3339, res.ExpiresAt); err == nil {
		shownExp = t.Local().Format("2006-01-02 15:04:05")
	}
	limits := "unlimited accesses"
	if *maxAccess > 0 {
		limits = fmt.Sprintf("max %d accesses", *maxAccess)
	}
	if *auth {
		limits += ", login required"
	}
	fmt.Fprintf(stdout, "Share link (expires %s, %s):\n%s\n\n", shownExp, limits, link)
	fmt.Fprintln(stdout, "Anyone with the FULL link can read this note. The part after '#' is the key and is never sent to the server.")
	fmt.Fprintf(stdout, "Revoke it with: client unshare %s\n", res.ShareID)
	return nil
}

// parseShareLink tách link http://host:port/s/<share_id>#<khóa>. Kiểm tra định dạng TRƯỚC khi
// gọi server, vì mỗi lần truy cập thành công đều tiêu tốn một lượt của link.
func parseShareLink(link string) (origin, shareID string, key []byte, err error) {
	u, perr := url.Parse(strings.TrimSpace(link))
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", nil, errors.New("not a valid http(s) share link")
	}
	if !strings.HasPrefix(u.Path, "/s/") {
		return "", "", nil, errors.New("not a share link (expected .../s/<share_id>#<key>)")
	}
	shareID = strings.TrimPrefix(u.Path, "/s/")
	if shareID == "" || strings.Contains(shareID, "/") {
		return "", "", nil, errors.New("not a share link (expected .../s/<share_id>#<key>)")
	}
	frag := strings.TrimRight(u.Fragment, "=")
	if frag == "" {
		return "", "", nil, errors.New("the link has no key after '#': copy the whole link (put it in quotes). For a note shared privately with you, use: client open <share_id>")
	}
	key, derr := base64.RawURLEncoding.DecodeString(frag)
	if derr != nil || len(key) != crypto.KeySize {
		return "", "", nil, errors.New("the key in the link is invalid or truncated")
	}
	return u.Scheme + "://" + u.Host, shareID, key, nil
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// tokenForOrigin chỉ trả token đăng nhập khi link trỏ đúng server đang cấu hình (SN_SERVER),
// để không gửi JWT cho một máy chủ lạ chỉ vì người dùng mở link của nó.
func tokenForOrigin(origin string) string {
	if originOf(origin) != originOf(serverURL()) {
		return ""
	}
	s, err := activeSession()
	if err != nil {
		return ""
	}
	return s.Token
}

// cmdOpen: tải ciphertext từ link rồi giải mã bằng khóa sau '#'. Không cần mật khẩu.
func cmdOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	out := fs.String("o", "", "output file or directory (default: current directory, original name)")
	force := fs.Bool("f", false, "overwrite the output file if it exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: client open [-o path] [-f] \"<link>\" | <share_id>")
	}

	// Không có '/' nghĩa là share_id của một share E2EE gửi riêng cho mình (xem `client inbox`).
	if arg := strings.TrimSpace(fs.Arg(0)); !strings.Contains(arg, "/") {
		return openE2EE(arg, *out, *force)
	}

	origin, shareID, key, err := parseShareLink(fs.Arg(0))
	if err != nil {
		return err
	}
	defer crypto.Wipe(key)

	token := tokenForOrigin(origin)
	var shared sharedNote
	if err := doJSONTo(origin, "GET", "/s/"+url.PathEscape(shareID), token, nil, &shared); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			switch ae.Status {
			case http.StatusNotFound:
				return errors.New("link not found")
			case http.StatusGone:
				return errors.New("this link has expired, was revoked, or reached its access limit")
			case http.StatusUnauthorized:
				if token == "" {
					return errors.New("this link requires login: run `client login <username>` (on the same server) and try again")
				}
				return errors.New("this link requires login, but your session was rejected: log in again")
			case http.StatusForbidden:
				return errors.New("this link was shared with a different user")
			}
		}
		return err
	}
	if shared.RecipientWrappedKey != "" || shared.EphemeralPublicKey != "" {
		return errors.New("this is an end-to-end encrypted share for one recipient: `open` only supports public links")
	}

	ciphertext, e1 := base64.StdEncoding.DecodeString(shared.Ciphertext)
	nonce, e2 := base64.StdEncoding.DecodeString(shared.Nonce)
	if e1 != nil || e2 != nil {
		return errors.New("server returned malformed note data")
	}
	plaintext, err := crypto.Open(key, nonce, ciphertext, crypto.NoteAAD(shared.Filename))
	if err != nil {
		return errors.New("cannot decrypt: the key in the link is wrong, or the data was tampered with")
	}
	defer crypto.Wipe(plaintext)

	dest := *out
	if dest == "" {
		dest = safeFilename(shared.Filename)
	} else if st, err := os.Stat(dest); err == nil && st.IsDir() {
		dest = filepath.Join(dest, safeFilename(shared.Filename))
	}
	if err := writeOutput(dest, plaintext, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Saved %s (%s)\n", dest, humanSize(int64(len(plaintext))))
	return nil
}

// shareIDFromArg nhận share_id hoặc cả link (chỉ lấy phần id, bỏ phần khóa sau '#').
func shareIDFromArg(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if !strings.Contains(arg, "/") {
		if arg == "" {
			return "", errors.New("share id must not be empty")
		}
		return arg, nil
	}
	u, err := url.Parse(arg)
	if err != nil || !strings.HasPrefix(u.Path, "/s/") {
		return "", errors.New("expected a share id or a share link (.../s/<share_id>)")
	}
	id := strings.TrimPrefix(u.Path, "/s/")
	if id == "" || strings.Contains(id, "/") {
		return "", errors.New("expected a share id or a share link (.../s/<share_id>)")
	}
	return id, nil
}

// cmdUnshare: DELETE /shares/{share_id}. Các lần truy cập sau đó server trả 410.
func cmdUnshare(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client unshare <share_id | link>")
	}
	id, err := shareIDFromArg(args[0])
	if err != nil {
		return err
	}
	if err := doAuthed("DELETE", "/shares/"+url.PathEscape(id), nil, nil); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return errors.New("share not found")
		}
		return err
	}
	fmt.Fprintln(stdout, "Share revoked: the link no longer works.")
	return nil
}
