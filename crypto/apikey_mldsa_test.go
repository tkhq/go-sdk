package crypto_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"crypto/mldsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/tkhq/go-sdk/crypto"
)

func TestMLDSA44APIKey(t *testing.T) {
	key, err := crypto.NewAPIKey(crypto.WithScheme(crypto.SchemeMLDSA44))
	require.NoError(t, err)

	t.Run("encodings", func(t *testing.T) {
		seed, err := hex.DecodeString(key.GetPrivateKey())
		require.NoError(t, err)
		assert.Len(t, seed, mldsa.PrivateKeySize)

		privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		require.NoError(t, err)
		assert.Equal(t, hex.EncodeToString(privateKey.PublicKey().Bytes()), key.GetPublicKey())
		assert.Equal(t, string(crypto.SchemeMLDSA44), key.GetMetadata().Scheme)

		keyID := sha256.Sum256(privateKey.PublicKey().Bytes())
		assert.Equal(t, hex.EncodeToString(keyID[:]), key.StampPublicKey())
	})

	t.Run("key file round trip", func(t *testing.T) {
		stored := key.GetPrivateKey() + ":" + key.GetCurve()
		assert.Equal(t, key.GetPrivateKey()+":ml-dsa-44", stored)

		loaded, err := crypto.KeyFactory[*crypto.APIKey, crypto.APIKeyMetadata]{}.FromTurnkeyPrivateKey(stored)
		require.NoError(t, err)
		assert.Equal(t, crypto.SchemeMLDSA44, loaded.GetScheme())
		assert.Equal(t, key.GetPublicKey(), loaded.GetPublicKey())
		assert.Equal(t, key.StampPublicKey(), loaded.StampPublicKey())
	})

	t.Run("wrong seed length", func(t *testing.T) {
		_, err := crypto.FromTurnkeyPrivateKey("00", crypto.SchemeMLDSA44)
		assert.ErrorContains(t, err, "decode ml-dsa-44 seed")
	})
}
