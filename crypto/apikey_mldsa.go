package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"crypto/mldsa"
)

type mlDSA44Key struct {
	privKey *mldsa.PrivateKey
}

// sign produces a pure ML-DSA-44 signature with an empty context
// We encode the signature as unpadded base64url to save bytes on the wire for PQ signatures.
func (k *mlDSA44Key) sign(msg []byte) (string, error) {
	sig, err := k.privKey.Sign(nil, msg, nil)
	if err != nil {
		return "", fmt.Errorf("sign ml-dsa-44: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// fromMLDSA44PrivateKey creates a Turnkey API key from an ML-DSA private key.
// The "private key" of the resulting API key is the hex-encoded FIPS 204 seed.
func fromMLDSA44PrivateKey(privateKey *mldsa.PrivateKey) *APIKey {
	publicKey := privateKey.PublicKey().Bytes()
	keyID := sha256.Sum256(publicKey)

	return &APIKey{
		TkPrivateKey:  hex.EncodeToString(privateKey.Bytes()),
		TkPublicKey:   hex.EncodeToString(publicKey),
		underlyingKey: &mlDSA44Key{privKey: privateKey},
		scheme:        SchemeMLDSA44,
		keyID:         hex.EncodeToString(keyID[:]),
	}
}

// newMLDSA44Key generates a new random ML-DSA-44 key pair.
func newMLDSA44Key() (*APIKey, error) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}

	return fromMLDSA44PrivateKey(privateKey), nil
}

// fromMLDSA44Key creates an ML-DSA-44 API key from the a hex-encoded FIPS 204 seed.
func fromMLDSA44Key(encodedPrivateKey string) (*APIKey, error) {
	seed, err := hex.DecodeString(encodedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decode hex: %w", err)
	}
	defer clear(seed)

	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("decode ml-dsa-44 seed: %w", err)
	}

	return fromMLDSA44PrivateKey(privateKey), nil
}
