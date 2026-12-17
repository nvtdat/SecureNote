package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
)

type Server struct {
	cfg *Config
	db  *sql.DB
}

func main() {
	cfg := loadConfig()
	db, err := OpenDB(cfg.DBPath)
	if err != nil {
		log.Fatal("Failed to open database:", err)
	}
	defer db.Close()

	server := &Server{
		cfg: cfg,
		db:  db,
	}
	log.Println("Server is running on", server.cfg.Addr)
	log.Fatal(http.ListenAndServe(server.cfg.Addr, server.routes()))
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Hàm xử lý Request
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", s.handlePing)
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /me", s.requireAuth(s.handleMe))

	// Các route xử lý ghi chú và chia sẻ sẽ được thêm vào đây
	mux.HandleFunc("POST /notes", s.requireAuth(s.handleUploadNote))
	mux.HandleFunc("GET /notes", s.requireAuth(s.handleListNotes))
	mux.HandleFunc("GET /notes/{id}", s.requireAuth(s.handleGetNote))
	mux.HandleFunc("DELETE /notes/{id}", s.requireAuth(s.handleDeleteNote))

	//Hàm xử lý chia sẻ ghi chú
	mux.HandleFunc("POST /notes/{id}/shares", s.requireAuth(s.handleCreateShare))
	mux.HandleFunc("GET /s/{share_id}", s.handleGetShare)
	mux.HandleFunc("DELETE /shares/{share_id}", s.requireAuth(s.handleDeleteShare))
	mux.HandleFunc("PUT /me/pubkey", s.requireAuth(s.handlePutPubKey))
	mux.HandleFunc("GET /users/{username}/pubkey", s.requireAuth(s.handleGetPubKey))
	mux.HandleFunc("GET /shared-with-me", s.requireAuth(s.handleSharedWithMe))
	mux.HandleFunc("GET /notes/{id}/shares", s.requireAuth(s.handleListShares))
	return mux
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
