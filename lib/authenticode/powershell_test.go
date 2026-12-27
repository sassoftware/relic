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
	"crypto"
	"testing"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/stretchr/testify/assert"
)

// If the "# SIG # Begin signature block" marker is not preceded by a real
// line (e.g. it is the very first line of the "script"), there is no
// previous line to trim a line ending from. DigestPowershell must return an
// error instead of panicking on the negative slice bound.
func TestDigestPowershell_MarkerWithNoPrecedingLineDoesNotPanic(t *testing.T) {
	input := []byte("# SIG # Begin signature block\r\n# SIG # End signature block\r\n")
	assert.NotPanics(t, func() {
		_, err := authenticode.DigestPowershell(bytes.NewReader(input), authenticode.SigStyleHash, crypto.SHA256)
		assert.Error(t, err)
	})
}
