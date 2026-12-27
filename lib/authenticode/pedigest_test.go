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

package authenticode_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/stretchr/testify/assert"
)

// a minimal DOS+COFF header with a controllable SizeOfOptionalHeader, and
// enough trailing bytes to satisfy the optional-header read itself
func minimalPEHeader(sizeOfOptHeader uint16) []byte {
	buf := make([]byte, 64+4+20+int(sizeOfOptHeader))
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:], 64)
	copy(buf[64:68], []byte{'P', 'E', 0, 0})
	// COFF FileHeader is 20 bytes starting at 68; SizeOfOptionalHeader is the
	// 7th uint16 field (offset 16 within the header).
	binary.LittleEndian.PutUint16(buf[68+16:], sizeOfOptHeader)
	return buf
}

// A PE/COFF header declaring an optional header shorter than the 2 bytes
// needed for its magic number must not panic: it is simply not a valid PE
// file.
func TestVerifyPE_ShortOptionalHeaderDoesNotPanic(t *testing.T) {
	for _, n := range []uint16{0, 1} {
		b := minimalPEHeader(n)
		assert.NotPanics(t, func() {
			_, err := authenticode.VerifyPE(bytes.NewReader(b), false)
			assert.Error(t, err)
		})
	}
}
