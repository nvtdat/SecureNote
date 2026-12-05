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
		bytes := make([]byte, 32)
		_, err := rand.Read(bytes)
		if err != nil {
			log.Fatal("Failed to generate JWT secret:", err)
		}
	}
	cfg.JWTSecret = []byte(secret)
	return &cfg
}
