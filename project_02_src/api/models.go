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

// Định nghĩa phần Chia sẻ và công khai notes
type PubKeyRequest struct {
	PublicKey string `json:"public_key"`
}

type PubKeyResponse struct {
	Username  string `json:"username"`
	PublicKey string `json:"public_key"`
}

type ShareInfo struct {
	ShareID     string  `json:"share_id"`
	ExpiresAt   string  `json:"expires_at"`
	MaxAccess   *int    `json:"max_access"`
	AccessCount int     `json:"access_count"`
	Revoked     bool    `json:"revoked"`
	Recipient   *string `json:"recipient"`
}

type ShareListResponse struct {
	Shares []ShareInfo `json:"shares"`
}

type SharedWithMeItem struct {
	ShareID   string `json:"share_id"`
	Filename  string `json:"filename"`
	From      string `json:"from"`
	ExpiresAt string `json:"expires_at"`
}

type SharedWithMeResponse struct {
	Shares []SharedWithMeItem `json:"shares"`
}

type ShareCreateRequest struct {
	ExpiresAt           string `json:"expires_at"`
	MaxAccess           *int   `json:"max_access"`
	RequireAuth         bool   `json:"require_auth"`
	Recipient           string `json:"recipient"`
	RecipientWrappedKey string `json:"recipient_wrapped_key"`
	EphemeralPublicKey  string `json:"ephemeral_public_key"`
}

type ShareCreateResponse struct {
	ShareID   string `json:"share_id"`
	ExpiresAt string `json:"expires_at"`
}

type ShareAccessResponse struct {
	Filename            string `json:"filename"`
	Ciphertext          string `json:"ciphertext"`
	Nonce               string `json:"nonce"`
	EphemeralPublicKey  string `json:"ephemeral_public_key,omitempty"`
	RecipientWrappedKey string `json:"recipient_wrapped_key,omitempty"`
}
