package disclosure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
)

type Spec struct {
	ID, File, Rule, Material string
	Line                     int
}

type Fixture struct {
	Spec
	Input  []byte
	Copy   []byte
	values [][]byte
}

func NewFixture(spec Spec) (Fixture, error) {
	fixture := Fixture{Spec: spec}
	switch spec.Material {
	case "credential":
		random := make([]byte, 24)
		if _, err := rand.Read(random); err != nil {
			return Fixture{}, fmt.Errorf("generate %s", spec.ID)
		}
		password := "Disposable-" + base64.RawURLEncoding.EncodeToString(random) + "<%+~"
		fixture.Copy = []byte("cbom-corpus-non-account:" + password)
		fixture.Input = fmt.Appendf(nil, "# Disposable synthetic corpus credential\ncurl --user '%s' https://example.invalid\n", fixture.Copy)
		fixture.values = [][]byte{fixture.Copy, []byte(password)}
	case "private-key":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return Fixture{}, fmt.Errorf("generate %s", spec.ID)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return Fixture{}, fmt.Errorf("encode %s", spec.ID)
		}
		body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		fixture.Copy = bytes.TrimSpace(body)
		fixture.Input = append([]byte("# Disposable synthetic corpus key\n"), body...)
		fixture.values = [][]byte{fixture.Copy, der, key, key.Seed()}
	default:
		return Fixture{}, fmt.Errorf("unknown synthetic material type")
	}
	return fixture, nil
}

func (f Fixture) MatchesFinding(secret string) bool {
	return bytes.Equal(bytes.Trim([]byte(secret), "'\"\r\n"), f.Copy)
}

func ValidPrivateKey(data []byte) bool {
	block, remainder := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(remainder)) != 0 {
		return false
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	_, matches := key.(ed25519.PrivateKey)
	return err == nil && matches
}
