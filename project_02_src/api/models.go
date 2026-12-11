package api

type RegisterRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
	KDFSalt   string `json:"kdf_salt"`
}

type MessageResponse struct {
	Message string `json:"message"`
}

// Định nghĩa Note struct để tránh lỗi khi gọi API /notes, mặc dù client không dùng nó.
type NoteUploadRequest struct {
	Filename   string `json:"filename"`
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
	WrappedKey string `json:"wrapped_key"`
	WrapNonce  string `json:"wrap_nonce"`
}

type NoteUploadResponse struct {
	NoteID string `json:"note_id"`
}

type NoteSummary struct {
	NoteID     string `json:"note_id"`
	Filename   string `json:"filename"`
	Size       int64  `json:"size"`
	CreatedAt  string `json:"created_at"`
	ShareCount int    `json:"share_count"`
}

type NoteListResponse struct {
	Notes []NoteSummary `json:"notes"`
}

type NoteResponse struct {
	NoteID     string `json:"note_id"`
	Filename   string `json:"filename"`
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
	WrappedKey string `json:"wrapped_key"`
	WrapNonce  string `json:"wrap_nonce"`
}
