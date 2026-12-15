package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"securenote/api"
	"securenote/crypto"
)

// Server giới hạn ciphertext 10 MiB (đã gồm tag GCM 16 byte).
const maxPlaintext = 10<<20 - crypto.TagSize

const maxFilenameLen = 255

var enc = base64.StdEncoding.EncodeToString

// validateFilename khớp với server/notes.go.
func validateFilename(name string) string {
	n := utf8.RuneCountInString(name)
	if n < 1 || n > maxFilenameLen {
		return "filename must be 1-255 characters"
	}
	if name == "." || name == ".." {
		return "invalid filename"
	}
	bad := func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) }
	if strings.IndexFunc(name, bad) >= 0 {
		return "filename must not contain path separators or control characters"
	}
	return ""
}

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// safeFilename biến tên file do server trả về thành tên an toàn để ghi ra đĩa:
// bỏ thành phần đường dẫn, thay ký tự cấm trên Windows, tránh tên thiết bị đặc biệt (CON, NUL...).
// Dữ liệu từ server không được tin, kể cả khi nó đã qua kiểm tra lúc upload.
func safeFilename(name string) string {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			b.WriteRune('_')
		} else {
			b.WriteRune(r)
		}
	}
	s := strings.TrimRight(b.String(), " .")
	if s == "" {
		return "note"
	}
	stem := strings.ToUpper(strings.SplitN(s, ".", 2)[0])
	if windowsReserved[stem] {
		s = "_" + s
	}
	return s
}

func humanSize(n int64) string {
	if n < 0 {
		n = 0
	}
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
}

func notFoundAs(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return errors.New("note not found")
	}
	return err
}

// cmdUpload: sinh khóa -> mã hóa -> bọc khóa -> POST /notes.
func cmdUpload(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client upload <file>")
	}
	filePath := args[0]

	filename := filepath.Base(filePath)
	if msg := validateFilename(filename); msg != "" {
		return errors.New(msg)
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("cannot upload a directory")
	}
	if info.Size() > maxPlaintext {
		return errors.New("file too large (max 10 MB)")
	}

	// Kiểm tra đăng nhập trước khi bắt nhập mật khẩu.
	sess, err := activeSession()
	if err != nil {
		return err
	}

	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	// Đọc tối đa maxPlaintext+1 byte để phát hiện file phình to sau lúc Stat.
	data, err := io.ReadAll(io.LimitReader(f, maxPlaintext+1))
	if err != nil {
		return err
	}
	defer crypto.Wipe(data)
	if len(data) > maxPlaintext {
		return errors.New("file too large (max 10 MB)")
	}

	password, err := readPassword("Password (protects the note key): ")
	if err != nil {
		return err
	}
	// Phải xác minh mật khẩu với server trước. Nếu gõ sai mà vẫn bọc khóa, khóa bọc sẽ
	// khác khóa bọc thật và ghi chú không bao giờ mở lại được.
	fresh, err := Login(sess.Username, password)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			return errors.New("wrong password")
		}
		return err
	}
	_ = SaveSession(fresh) // làm mới token luôn; nếu lưu lỗi thì token cũ vẫn dùng được

	salt, err := base64.StdEncoding.DecodeString(fresh.KDFSalt)
	if err != nil {
		return errors.New("bad kdf_salt from server")
	}
	wrapKey, err := crypto.DeriveWrapKey(password, salt)
	if err != nil {
		return err
	}
	defer crypto.Wipe(wrapKey)

	fileKey, err := crypto.NewFileKey() // mỗi ghi chú một khóa riêng
	if err != nil {
		return err
	}
	defer crypto.Wipe(fileKey)

	nonce, ciphertext, err := crypto.Seal(fileKey, data, crypto.NoteAAD(filename))
	if err != nil {
		return err
	}
	wrapNonce, wrapped, err := crypto.WrapKey(wrapKey, fileKey, fresh.Username)
	if err != nil {
		return err
	}

	var res api.NoteUploadResponse
	err = doAuthed("POST", "/notes", api.NoteUploadRequest{
		Filename:   filename,
		Ciphertext: enc(ciphertext),
		Nonce:      enc(nonce),
		WrappedKey: enc(wrapped),
		WrapNonce:  enc(wrapNonce),
	}, &res)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusRequestEntityTooLarge {
			return errors.New("note too large (max 10 MB)")
		}
		return err
	}
	fmt.Fprintf(stdout, "Uploaded %q (%s) as note %s\n", filename, humanSize(int64(len(data))), res.NoteID)
	return nil
}

// cmdList: GET /notes.
func cmdList(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: client list")
	}
	var res api.NoteListResponse
	if err := doAuthed("GET", "/notes", nil, &res); err != nil {
		return err
	}
	if len(res.Notes) == 0 {
		fmt.Fprintln(stdout, "No notes.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSIZE\tUPLOADED\tSHARES")
	for _, n := range res.Notes {
		uploaded := n.CreatedAt
		if t, err := time.Parse(time.RFC3339, n.CreatedAt); err == nil {
			uploaded = t.Local().Format("2006-01-02 15:04")
		}
		// size do server trả là độ dài ciphertext, đã cộng tag GCM.
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n",
			n.NoteID, n.Filename, humanSize(n.Size-crypto.TagSize), uploaded, n.ShareCount)
	}
	return tw.Flush()
}

// cmdDownload: GET /notes/{id} -> mở bọc khóa -> giải mã -> ghi file.
func cmdDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	out := fs.String("o", "", "output file or directory (default: current directory, original name)")
	force := fs.Bool("f", false, "overwrite the output file if it exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: client download [-o path] [-f] <note_id>")
	}
	id := fs.Arg(0)

	sess, err := activeSession()
	if err != nil {
		return err
	}
	var note api.NoteResponse
	if err := doAuthed("GET", "/notes/"+url.PathEscape(id), nil, &note); err != nil {
		return notFoundAs(err)
	}

	ciphertext, e1 := base64.StdEncoding.DecodeString(note.Ciphertext)
	nonce, e2 := base64.StdEncoding.DecodeString(note.Nonce)
	wrapped, e3 := base64.StdEncoding.DecodeString(note.WrappedKey)
	wrapNonce, e4 := base64.StdEncoding.DecodeString(note.WrapNonce)
	salt, e5 := base64.StdEncoding.DecodeString(sess.KDFSalt)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return errors.New("server returned malformed note data")
	}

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

	plaintext, err := crypto.Open(fileKey, nonce, ciphertext, crypto.NoteAAD(note.Filename))
	if err != nil {
		return errors.New("note is corrupted or was tampered with (authentication failed)")
	}
	defer crypto.Wipe(plaintext)

	dest := *out
	if dest == "" {
		dest = safeFilename(note.Filename)
	} else if st, err := os.Stat(dest); err == nil && st.IsDir() {
		dest = filepath.Join(dest, safeFilename(note.Filename))
	}
	if err := writeOutput(dest, plaintext, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Saved %s (%s)\n", dest, humanSize(int64(len(plaintext))))
	return nil
}

// writeOutput không ghi đè file có sẵn trừ khi force.
func writeOutput(dest string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(dest, flags, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%q already exists (use -f to overwrite, or -o to choose another path)", dest)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// cmdDelete: DELETE /notes/{id}, có hỏi xác nhận trừ khi dùng -y.
func cmdDelete(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	yes := fs.Bool("y", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: client delete [-y] <note_id>")
	}
	id := fs.Arg(0)

	if _, err := activeSession(); err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintf(os.Stderr, "Delete note %s? This cannot be undone. [y/N]: ", id)
		line, err := stdin.ReadString('\n')
		if err != nil && line == "" {
			return errors.New("cancelled")
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			fmt.Fprintln(stdout, "Cancelled.")
			return nil
		}
	}

	if err := doAuthed("DELETE", "/notes/"+url.PathEscape(id), nil, nil); err != nil {
		return notFoundAs(err)
	}
	fmt.Fprintln(stdout, "Deleted.")
	return nil
}
