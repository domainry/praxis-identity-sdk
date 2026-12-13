package ed25519trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"

	"github.com/domainry/praxis-identity-sdk/internal/strictjson"
	"github.com/domainry/praxis-identity-sdk/securefile"
)

const maximumTrustBundleBytes = 64 << 10

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func Copy(values map[string]ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, errors.New("verification key count is invalid")
	}
	result := make(map[string]ed25519.PublicKey, len(values))
	for keyID, publicKey := range values {
		if !keyIDPattern.MatchString(keyID) || len(publicKey) != ed25519.PublicKeySize {
			return nil, errors.New("verification key is invalid")
		}
		result[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	return result, nil
}

func Read(path, label string) (map[string]ed25519.PublicKey, error) {
	content, err := securefile.Read(path, securefile.Policy{Label: label, Maximum: maximumTrustBundleBytes})
	if err != nil {
		return nil, errors.New("verification trust bundle is invalid")
	}
	var document struct {
		Keys []struct {
			KeyType   string `json:"kty"`
			Use       string `json:"use"`
			Algorithm string `json:"alg"`
			KeyID     string `json:"kid"`
			Curve     string `json:"crv"`
			X         string `json:"x"`
		} `json:"keys"`
	}
	if strictjson.Decode(content, &document) != nil || len(document.Keys) == 0 || len(document.Keys) > 16 {
		return nil, errors.New("verification trust bundle is invalid")
	}
	keys := make(map[string]ed25519.PublicKey, len(document.Keys))
	for _, key := range document.Keys {
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(key.X)
		if key.KeyType != "OKP" || key.Use != "sig" || key.Algorithm != "EdDSA" || key.Curve != "Ed25519" ||
			!keyIDPattern.MatchString(key.KeyID) || decodeErr != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, errors.New("verification trust bundle contains an invalid key")
		}
		if _, duplicate := keys[key.KeyID]; duplicate {
			return nil, errors.New("verification trust bundle contains a duplicate key")
		}
		keys[key.KeyID] = append(ed25519.PublicKey(nil), decoded...)
	}
	return keys, nil
}
