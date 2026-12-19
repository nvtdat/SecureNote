package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// Dùng chung một reader cho mọi lần đọc từ stdin không phải terminal (pipe, script test),
// nếu không dữ liệu đã đọc sẵn vào bộ đệm sẽ bị mất ở lần đọc thứ hai.
var stdin = bufio.NewReader(os.Stdin)

// stdout là nơi các lệnh ghi kết quả (đổi được trong test).
var stdout io.Writer = os.Stdout

// readPassword là biến hàm để test có thể thay bằng bản giả.
var readPassword = readPasswordTerminal

func usage() {
	fmt.Fprintln(os.Stderr, `SecureNote client

Usage:
  client register <username>        create an account (asks password twice)
  client login <username>           log in and save the session
  client logout                     delete the local session
  client status                     show the local session

  client upload <file>              encrypt a file and upload it
  client list                       list your notes
  client download [-o path] [-f] <note_id>
                                    download and decrypt a note
  client delete [-y] <note_id>      delete a note

  client share [-t 24h] [-n max] [-auth] [-base url] <note_id>
                                    create a temporary public link
  client open [-o path] [-f] "<link>"
                                    download and decrypt a note from a link
  client unshare <share_id | link>  revoke a link

  client keygen                     create your E2EE key and register its public part
  client share -to <user> [-t 24h] [-n max] <note_id>
                                    share privately, end-to-end encrypted, with one user
  client inbox                      list notes shared privately with you
  client open [-o path] [-f] <share_id>
                                    open a note shared privately with you

Notes:
  - Flags go BEFORE the note id. If an id starts with '-', write: client delete -- <id>
  - upload/download/share ask for your password to protect/unlock the note key.
  - Put share links in quotes: they contain '#'.

Environment:
  SN_SERVER   server address (default http://localhost:8080)`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "register":
		err = cmdRegister(os.Args[2:])
	case "login":
		err = cmdLogin(os.Args[2:])
	case "logout":
		err = cmdLogout()
	case "status":
		err = cmdStatus()
	case "upload":
		err = cmdUpload(os.Args[2:])
	case "list":
		err = cmdList(os.Args[2:])
	case "download":
		err = cmdDownload(os.Args[2:])
	case "delete":
		err = cmdDelete(os.Args[2:])
	case "share":
		err = cmdShare(os.Args[2:])
	case "open":
		err = cmdOpen(os.Args[2:])
	case "unshare":
		err = cmdUnshare(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "inbox":
		err = cmdInbox(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// readPasswordTerminal đọc mật khẩu ẩn khi chạy trong terminal; nếu stdin là pipe thì đọc một dòng.
// Không nhận mật khẩu qua tham số dòng lệnh vì nó lưu lại trong lịch sử shell.
func readPasswordTerminal(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := stdin.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdRegister(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client register <username>")
	}
	username := normalizeUsername(args[0])
	if msg := validateUsername(username); msg != "" {
		return errors.New(msg)
	}

	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	if msg := validatePassword(password, username); msg != "" {
		return errors.New(msg)
	}
	confirm, err := readPassword("Confirm password: ")
	if err != nil {
		return err
	}
	if password != confirm {
		return errors.New("passwords do not match")
	}

	if err := Register(username, password); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusConflict {
			return errors.New("username already exists")
		}
		return err
	}
	fmt.Printf("Registered %q. Now run: client login %s\n", username, username)
	return nil
}

func cmdLogin(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client login <username>")
	}
	username := normalizeUsername(args[0])
	if username == "" {
		return errors.New("username must not be empty")
	}

	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	// Không áp quy tắc đăng ký ở đây (tránh lộ quy tắc cho tài khoản cũ), chỉ chặn đầu vào vô lý.
	if password == "" || utf8.RuneCountInString(password) > passwordMax {
		return errors.New("invalid username or password")
	}

	sess, err := Login(username, password)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			return errors.New("invalid username or password")
		}
		return err
	}
	if err := SaveSession(sess); err != nil {
		return fmt.Errorf("logged in but cannot save session: %w", err)
	}
	fmt.Printf("Logged in as %s (session valid until %s)\n",
		sess.Username, sess.ExpiresAt.Local().Format("2006-01-02 15:04:05"))
	return nil
}

func cmdLogout() error {
	if err := ClearSession(); err != nil {
		return err
	}
	fmt.Println("Logged out.")
	return nil
}

func cmdStatus() error {
	s, err := LoadSession()
	if err != nil {
		return err
	}
	state := "valid"
	if time.Now().After(s.ExpiresAt) {
		state = "EXPIRED, please login again"
	}
	fmt.Printf("User: %s\nExpires: %s (%s)\n",
		s.Username, s.ExpiresAt.Local().Format("2006-01-02 15:04:05"), state)
	return nil
}
