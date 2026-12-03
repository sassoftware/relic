package pgptools_test

import (
	"bytes"
	"crypto"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/sassoftware/relic/v8/lib/pgptools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClearSign(t *testing.T) {
	// create a key
	entity, err := openpgp.NewEntity("test", "", "", &packet.Config{
		Algorithm: packet.PubKeyAlgoRSA,
		RSABits:   2048,
	})
	require.NoError(t, err)
	// sign something
	payload := "foo\nbar\nbaz\n"
	var detachedSig bytes.Buffer
	require.NoError(t, pgptools.DetachClearSign(&detachedSig, entity,
		strings.NewReader(payload),
		&packet.Config{
			DefaultHash: crypto.SHA256,
		},
	))
	// reassemble into an inline signature
	var mergedSig bytes.Buffer
	require.NoError(t, pgptools.MergeClearSign(&mergedSig, detachedSig.Bytes(), strings.NewReader(payload)))
	// validate the assembled message
	keyring := openpgp.EntityList{entity}
	block, rest := clearsign.Decode(mergedSig.Bytes())
	assert.Empty(t, rest)
	if assert.NotNil(t, block) {
		signer, err := block.VerifySignature(keyring, nil)
		if assert.NoError(t, err) {
			assert.Equal(t, signer.PrimaryKey.KeyId, entity.PrimaryKey.KeyId)
		}
	}
}
