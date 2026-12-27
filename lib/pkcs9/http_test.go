//
// Copyright (c) SAS Institute Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package pkcs9

import (
	"encoding/asn1"
	"testing"

	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/stretchr/testify/assert"
)

// A timestamp token whose signed content is empty (ContentInfo.Bytes()
// legitimately returns a nil slice when the content is omitted) must not
// panic on an index into that empty slice.
func TestUnpackTokenInfo_EmptyContentDoesNotPanic(t *testing.T) {
	psd := &pkcs7.ContentInfoSignedData{
		Content: pkcs7.SignedData{
			ContentInfo: pkcs7.ContentInfo{
				Raw:         asn1.RawContent{0x30, 0x03, 0x06, 0x01, 0x2a}, // SEQUENCE { OID 1.2 }, value omitted
				ContentType: asn1.ObjectIdentifier{1, 2},
			},
		},
	}
	assert.NotPanics(t, func() {
		_, err := unpackTokenInfo(psd)
		assert.Error(t, err)
	})
}
