package pem

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
	"golang.org/x/crypto/ssh"
)

// ParsePrivateKey decodes one matched PEM private key. It retains an opaque
// PKCS#8 block when the standard parser cannot identify its algorithm.
func ParsePrivateKey(match []byte, location string) (model.PEMBundle, error) {
	block, _ := pem.Decode(match)
	if block == nil {
		return model.PEMBundle{}, model.ErrNoMatch
	}
	key, err := parsePrivateKeyBlock(block, 0)
	if err == nil {
		return model.PEMBundle{Location: location, PrivateKeys: []model.PrivateKeyInfo{key}}, nil
	}
	if block.Type != "PRIVATE KEY" {
		return model.PEMBundle{}, err
	}
	return model.PEMBundle{
		Location: location, RawBlocks: []model.PEMBlock{rawPEMBlock(block, 0)}, ParseErrors: map[int]error{0: err},
	}, nil
}

func rawPEMBlock(block *pem.Block, index int) model.PEMBlock {
	return model.PEMBlock{Type: block.Type, Headers: block.Headers, Bytes: block.Bytes, Order: index}
}

func parsePrivateKeyBlock(block *pem.Block, index int) (model.PrivateKeyInfo, error) {
	var key crypto.PrivateKey
	var err error
	var format, source string
	switch block.Type {
	case "PRIVATE KEY":
		format, source = "PKCS#8", "PKCS8-PEM"
		key, err = x509compat.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		format, source = "RSA", "PKCS1-PEM"
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		format, source = "EC", "EC-PEM"
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "OPENSSH PRIVATE KEY":
		format, source = "OpenSSH", "PEM"
		key, err = ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
		if edKey, ok := key.(*ed25519.PrivateKey); ok {
			key = *edKey
		}
	default:
		return model.PrivateKeyInfo{}, model.ErrNoMatch
	}
	if err != nil {
		return model.PrivateKeyInfo{}, fmt.Errorf("failed to parse %s private key at position %d: %w", format, index, err)
	}
	return model.PrivateKeyInfo{Key: key, Type: keyType(key), Source: source, BlockIndex: index}, nil
}

func keyType(key crypto.PrivateKey) string {
	switch key.(type) {
	case *rsa.PrivateKey:
		return "RSA"
	case *ecdsa.PrivateKey:
		return "ECDSA"
	case ed25519.PrivateKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("Unknown (%T)", key)
	}
}
