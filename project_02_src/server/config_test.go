package main

import "testing"

func TestLoadConfigRandomSecret(t *testing.T) {
	t.Setenv("SN_JWT_SECRET", "")
	cfg := loadConfig()
	if len(cfg.JWTSecret) != 32 {
		t.Fatalf("secret ngau nhien phai dai 32 byte, nhan duoc %d", len(cfg.JWTSecret))
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("SN_JWT_SECRET", "secret-tu-bien-moi-truong")
	cfg := loadConfig()
	if string(cfg.JWTSecret) != "secret-tu-bien-moi-truong" {
		t.Fatalf("secret khong khop bien moi truong: %q", cfg.JWTSecret)
	}
}
