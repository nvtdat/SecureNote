package main

import (
	"crypto/rand"
	"log"
	"os"
)

type Config struct {
	Addr      string
	JWTSecret []byte
	DBPath    string
}

func getEnv(key, defaultValue string) string {
	value := os.Getenv(key)
	if value != "" {
		return value
	}
	return defaultValue
}

func loadConfig() *Config {
	cfg := Config{
		Addr:   getEnv("ADDR", ":8080"),
		DBPath: getEnv("DB_PATH", "data.db"),
	}

	secret := os.Getenv("SN_JWT_SECRET")
	if secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			log.Fatal("Failed to generate JWT secret:", err)
		}
		cfg.JWTSecret = b
		log.Println("SN_JWT_SECRET chưa đặt: dùng secret ngẫu nhiên, token sẽ mất hiệu lực khi server restart")
	} else {
		cfg.JWTSecret = []byte(secret)
	}
	return &cfg
}