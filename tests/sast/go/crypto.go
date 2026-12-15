package auth

import (
	"crypto/aes"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"math/rand"
)

func Fingerprint(data []byte) []byte {
	// ruleid: go-weak-hash
	sum := md5.Sum(data)
	// ruleid: go-weak-hash
	h := sha1.New()
	h.Write(sum[:])
	// ok: go-weak-hash
	strong := sha256.Sum256(data)
	return append(h.Sum(nil), strong[:]...)
}

func Legacy(key []byte) {
	// ruleid: go-weak-cipher
	des.NewTripleDESCipher(key)
	// ok: go-weak-cipher
	aes.NewCipher(key)
}

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

func GenerateResetToken() string {
	b := make([]byte, 32)
	for i := range b {
		// ruleid: go-math-rand-secret
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func Jitter() int {
	// ok: go-math-rand-secret
	return rand.Intn(250)
}

func NewSession() {
	// ruleid: go-math-rand-secret
	sessionID := rand.Int63()
	_ = sessionID
}
