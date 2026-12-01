package realip

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSCVParse(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "/", nil)
	_, err := parseSCC(req)
	assert.ErrorIs(t, err, errNotFound)

	req.Header.Set("Ssl-Client-Cert", `-----BEGIN%20CERTIFICATE-----%0A`+
		`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A`+
		`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A`+
		`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A`+
		`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb%2BEW72YOz%0A`+
		`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ%2BFDFYcU1OLMzlb9aBdwH42L%0A`+
		`%2BwwC%0A`+
		`-----END%20CERTIFICATE-----%0A`)
	certs, err := parseSCC(req)
	if assert.NoError(t, err) {
		assert.Len(t, certs, 1)
		assert.Equal(t, "12345678", certs[0].SerialNumber.String())
	}
}

func TestXFCCParse(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "/", nil)
	_, err := parseXFCC(req)
	assert.ErrorIs(t, err, errNotFound)

	// empty parts
	req.Header.Set("X-Forwarded-Client-Cert", ";;;")
	_, err = parseXFCC(req)
	assert.ErrorIs(t, err, errInvalid)

	// only non-cert fields
	req.Header.Set("X-Forwarded-Client-Cert", "Hash=nothelpful")
	_, err = parseXFCC(req)
	assert.ErrorIs(t, err, errNoCert)

	// url decoding fails
	req.Header.Set("X-Forwarded-Client-Cert", "Cert=%z")
	_, err = parseXFCC(req)
	assert.ErrorIs(t, err, errInvalid)

	// no PEM data
	req.Header.Set("X-Forwarded-Client-Cert", `Cert="garbage"`)
	_, err = parseXFCC(req)
	assert.ErrorIs(t, err, errInvalid)

	// no certs after decoding
	_, err = parseURLEncodedPEM("")
	assert.ErrorIs(t, err, errInvalid)

	// PEM but not a cert
	req.Header.Set("X-Forwarded-Client-Cert",
		`Cert="-----BEGIN%20NONSENSE-----%0Aaaaa%0A-----END%20NONSENSE-----%0A"`)
	_, err = parseXFCC(req)
	assert.ErrorIs(t, err, errInvalid)

	// bad cert
	req.Header.Set("X-Forwarded-Client-Cert",
		`Cert="-----BEGIN%20CERTIFICATE-----%0AMIII%0A-----END%20CERTIFICATE-----%0A"`)
	_, err = parseXFCC(req)
	assert.ErrorContains(t, err, "x509: malformed")

	// normal case
	req.Header.Set("X-Forwarded-Client-Cert",
		`Hash=whatever;Cert="-----BEGIN%20CERTIFICATE-----%0A`+
			`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A`+
			`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A`+
			`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A`+
			`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb%2BEW72YOz%0A`+
			`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ%2BFDFYcU1OLMzlb9aBdwH42L%0A`+
			`%2BwwC%0A-----END%20CERTIFICATE-----%0A"`)
	certs, err := parseXFCC(req)
	if assert.NoError(t, err) {
		assert.Len(t, certs, 1)
		assert.Equal(t, "12345678", certs[0].SerialNumber.String())
	}

	// cert chain provided
	req.Header.Set("X-Forwarded-Client-Cert",
		`Chain="-----BEGIN%20CERTIFICATE-----%0A`+
			`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A`+
			`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A`+
			`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A`+
			`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb%2BEW72YOz%0A`+
			`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ%2BFDFYcU1OLMzlb9aBdwH42L%0A`+
			`%2BwwC%0A-----END%20CERTIFICATE-----%0A`+
			`-----BEGIN%20CERTIFICATE-----%0A`+
			`MIHwMIGjoAMCAQICBAX14P8wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A`+
			`MjExMDMwMzQxWhcNMjYwMzEzMDMwMzQxWjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A`+
			`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A`+
			`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQBU8w3JFnbZVlNkpcJL%0A`+
			`lHc9GCdW0dYdpNRYA4EupGHCFdSqld8RFcNi%2B4NNNrbh6ESfXWRCcw0i7Y7VdY9Q%0A`+
			`SaUC%0A-----END%20CERTIFICATE-----%0A"`)
	certs, err = parseXFCC(req)
	if assert.NoError(t, err) {
		assert.Len(t, certs, 2)
		assert.Equal(t, "12345678", certs[0].SerialNumber.String())
		assert.Equal(t, "99999999", certs[1].SerialNumber.String())
	}
}

func TestXFCCSplit(t *testing.T) {
	t.Parallel()
	keys, err := splitXFCC(`Hash=whatever;Cert="-----BEGIN%20CERTIFICATE-----%0A` +
		`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A` +
		`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A` +
		`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A` +
		`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb%2BEW72YOz%0A` +
		`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ%2BFDFYcU1OLMzlb9aBdwH42L%0A` +
		`%2BwwC%0A-----END%20CERTIFICATE-----%0A"`)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"Hash": "whatever",
		"Cert": `-----BEGIN%20CERTIFICATE-----%0A` +
			`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw%0A` +
			`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD%0A` +
			`K2VwAyEAWgSW%2B7c2Q142dA%2Bjqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud%0A` +
			`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb%2BEW72YOz%0A` +
			`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ%2BFDFYcU1OLMzlb9aBdwH42L%0A` +
			`%2BwwC%0A-----END%20CERTIFICATE-----%0A`,
	}, keys)

	keys, err = splitXFCC(`Hash=123;Cert="whatever";URI="foo\"bar\"baz,oink"`)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"Hash": "123",
		"Cert": "whatever",
		"URI":  `foo"bar"baz,oink`,
	}, keys)

	keys, err = splitXFCC(`Cert="one,one",Cert="two,two"`)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"Cert": "two,two",
	}, keys)

	_, err = splitXFCC(`Cert="unterminated`)
	require.ErrorIs(t, err, errInvalid)
	_, err = splitXFCC(`nonsense`)
	require.ErrorIs(t, err, errInvalid)
	_, err = splitXFCC(`,;,`)
	require.ErrorIs(t, err, errInvalid)
}

func TestTraefik(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "/", nil)
	_, err := parseTraefik(req)
	assert.ErrorIs(t, err, errNotFound)

	req.Header.Set("X-Forwarded-Tls-Client-Cert",
		`MIHwMIGjoAMCAQICBAC8YU4wBQYDK2VwMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYw`+
			`MjExMDI1NzE4WhcNMjYwMzEzMDI1NzE4WjAPMQ0wCwYDVQQDDAR0ZXN0MCowBQYD`+
			`K2VwAyEAWgSW+7c2Q142dA+jqn9NWma2qmwXNXXxzNtPdffmGwOjITAfMB0GA1Ud`+
			`DgQWBBSIvtTgtIXouH3AqCOjA5xBxla5XzAFBgMrZXADQQAj1t00d8gb+EW72YOz`+
			`9BpUpCt/sN1Ehew7ROqYEamWeysFXKu3mQ4ylnJmQ+FDFYcU1OLMzlb9aBdwH42L`+
			`+wwC`)
	certs, err := parseTraefik(req)
	if assert.NoError(t, err) {
		assert.Len(t, certs, 1)
		assert.Equal(t, "12345678", certs[0].SerialNumber.String())
	}
}
