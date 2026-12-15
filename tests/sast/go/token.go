package auth

import (
	"crypto/rand"
	"encoding/hex"
)

func GenerateAPIKey() string {
	b := make([]byte, 32)
	// ok: go-math-rand-secret
	rand.Read(b)
	return hex.EncodeToString(b)
}
