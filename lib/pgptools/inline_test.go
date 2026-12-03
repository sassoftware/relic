package pgptools_test

import (
	"bytes"
	"crypto"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/sassoftware/relic/v8/lib/pgptools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeSignature(t *testing.T) {
	// create a key
	entity, err := openpgp.NewEntity("test", "", "", &packet.Config{
		Algorithm: packet.PubKeyAlgoRSA,
		RSABits:   2048,
	})
	require.NoError(t, err)
	// sign something
	payload := make([]byte, 100)
	var detachedSig bytes.Buffer
	require.NoError(t, openpgp.DetachSign(&detachedSig, entity,
		bytes.NewReader(payload),
		&packet.Config{
			DefaultHash: crypto.SHA256,
		}),
	)
	mergeAndVerify := func(t *testing.T, payloadReader io.Reader) {
		// reassemble into an inline signature
		var mergedSig bytes.Buffer
		require.NoError(t, pgptools.MergeSignature(&mergedSig, detachedSig.Bytes(), payloadReader, false, "payload"))
		// validate the assembled message
		keyring := openpgp.EntityList{entity}
		md, err := openpgp.ReadMessage(bytes.NewReader(mergedSig.Bytes()), keyring, nil, nil)
		require.NoError(t, err)
		// consuming unverified body triggers validation
		consumed, err := io.ReadAll(md.UnverifiedBody)
		require.NoError(t, err)
		assert.Equal(t, consumed, payload)
		assert.NoError(t, md.SignatureError)
		if assert.NotNil(t, md.Signature) {
			assert.True(t, md.Signature.CheckKeyIdOrFingerprint(entity.PrimaryKey))
		}
	}
	t.Run("Small", func(t *testing.T) {
		// test the path where we can detect the size of the payload
		payloadReader := bytes.NewReader(payload)
		mergeAndVerify(t, payloadReader)
	})
	t.Run("Large", func(t *testing.T) {
		// test the path where we cannot detect the size
		payloadReader := unseekableReader{Reader: bytes.NewReader(payload)}
		mergeAndVerify(t, payloadReader)
	})
}

type unseekableReader struct {
	io.Reader
}
