package realip

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

var (
	errNotFound = errors.New("header not found")
	errInvalid  = errors.New("decoding header failed")
	errNoCert   = errors.New("cert not provided in header")
)

// Parse a forwarded client certificate in the format nginx uses
func parseSCC(req *http.Request) ([]*x509.Certificate, error) {
	certString := req.Header.Get("Ssl-Client-Cert")
	if certString == "" {
		return nil, errNotFound
	}
	return parseURLEncodedPEM(certString)
}

// Parse a forwarded client certificate in the format envoy uses
//
// https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#x-forwarded-client-cert
func parseXFCC(req *http.Request) ([]*x509.Certificate, error) {
	header := strings.Join(req.Header.Values("X-Forwarded-Client-Cert"), ",")
	if header == "" {
		return nil, errNotFound
	}
	keys, err := splitXFCC(header)
	if err != nil {
		return nil, err
	}
	// Extract
	certString := keys["Chain"]
	if certString == "" {
		certString = keys["Cert"]
	}
	if certString == "" {
		return nil, errNoCert
	}
	return parseURLEncodedPEM(certString)
}

func parseURLEncodedPEM(certString string) ([]*x509.Certificate, error) {
	certString, err := url.PathUnescape(certString)
	if err != nil {
		return nil, errInvalid
	}
	var certs []*x509.Certificate
	pemData := []byte(certString)
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			if len(pemData) != 0 {
				return nil, errInvalid
			}
			break
		} else if block.Type != "CERTIFICATE" {
			return nil, errInvalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("decoding cert %d: %w", len(certs), err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errInvalid
	}
	return certs, nil
}

func splitXFCC(header string) (map[string]string, error) {
	var quoted, escaped bool
	var b strings.Builder
	var key string
	keys := make(map[string]string)
	// parse the header one character at a time
	for _, x := range header {
		switch {
		case escaped:
			// handling a backslash escape
			b.WriteRune(x)
			escaped = false
		case x == '\\':
			// escape the next character
			escaped = true
		case x == '"':
			// start or stop quoting
			quoted = !quoted
		case quoted:
			// any other char in quotes
			b.WriteRune(x)
		case x == '=':
			// remember the key
			key = b.String()
			b.Reset()
		case x == ';':
			// end of key-value pair
			if key != "" {
				keys[key] = b.String()
			}
			key = ""
			b.Reset()
		case x == ',':
			// end of segment. we only care about the last one, so discard
			// everything we got so far.
			clear(keys)
			key = ""
			b.Reset()
		default:
			b.WriteRune(x)
		}
	}
	if quoted || escaped {
		// unterminated quote or escape
		return nil, errInvalid
	}
	if key != "" {
		// complete the final value
		keys[key] = b.String()
	} else if b.Len() != 0 || len(keys) == 0 {
		// trailing garbage
		return nil, errInvalid
	}
	return keys, nil
}

// https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/passtlsclientcert/
func parseTraefik(req *http.Request) ([]*x509.Certificate, error) {
	certString := req.Header.Get("X-Forwarded-Tls-Client-Cert")
	if certString == "" {
		return nil, errNotFound
	}
	var certs []*x509.Certificate
	for pemString := range strings.SplitSeq(certString, ",") {
		certBytes, err := base64.StdEncoding.DecodeString(pemString)
		if err != nil {
			return nil, errInvalid
		}
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, fmt.Errorf("decoding cert %d: %w", len(certs), err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errInvalid
	}
	return certs, nil
}
