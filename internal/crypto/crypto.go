package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	ContextInfo = "pinentry-ctx-v1"
	PINInfo     = "pinentry-pin-v1"
)

type Envelope struct {
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
}

func DeriveKey(master []byte, requestID, info string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, master, []byte(requestID), info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return key, nil
}

func Encrypt(key []byte, aad string, plaintext []byte) (Envelope, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return Envelope{}, err
	}
	ciphertext := gcm.Seal(nil, iv, plaintext, []byte(aad))
	return Envelope{
		IV:         base64.RawURLEncoding.EncodeToString(iv),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext),
	}, nil
}

func Decrypt(key []byte, aad string, envelope Envelope) ([]byte, error) {
	iv, err := base64.RawURLEncoding.DecodeString(envelope.IV)
	if err != nil {
		return nil, errors.New("invalid IV encoding")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid ciphertext encoding")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(iv) != gcm.NonceSize() {
		return nil, errors.New("invalid IV size")
	}
	plaintext, err := gcm.Open(nil, iv, ciphertext, []byte(aad))
	if err != nil {
		return nil, errors.New("ciphertext authentication failed")
	}
	return plaintext, nil
}

func PairAAD(pairID string) string {
	return "pair:" + pairID
}

func ContextAAD(requestID, deviceID string) string {
	return requestID + ":" + deviceID + ":ctx"
}

func PINAAD(requestID, deviceID string, attempt int) string {
	return requestID + ":" + deviceID + ":pin:" + strconv.Itoa(attempt)
}

func Zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
