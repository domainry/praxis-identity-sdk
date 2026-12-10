package serviceidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/domainry/praxis-identity-sdk/securefile"
)

var ErrForbidden = errors.New("service principal forbidden")

const (
	WorkloadKeyAssurance = "urn:praxis:assurance:workload-key-possession"
	maxTokenBytes        = 16 << 10
	maxTrustBundleBytes  = 64 << 10
	maxTokenTTL          = 5 * time.Minute
	maxClockSkew         = 30 * time.Second
)

var (
	identifierPattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	authorizationRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	capabilitySegmentPattern     = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,127}$`)
)

type Grant struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

func (value Grant) normalize() Grant {
	value.Resource = strings.TrimSpace(value.Resource)
	value.Action = strings.TrimSpace(value.Action)
	return value
}

func (value Grant) validate() error {
	value = value.normalize()
	if !capabilitySegmentPattern.MatchString(value.Resource) || !capabilitySegmentPattern.MatchString(value.Action) {
		return ErrForbidden
	}
	return nil
}

type Principal struct {
	Issuer                string
	Subject               string
	Audience              string
	TokenID               string
	TenantID              string
	ApplicationKey        string
	WorkloadKeyID         string
	AuthorizationRevision string
	Grants                []Grant
	Assurance             string
	IssuedAt              time.Time
	ExpiresAt             time.Time
}

func (value Principal) Allows(grant Grant) bool {
	grant = grant.normalize()
	return slices.Contains(value.Grants, grant)
}

type Verifier struct {
	issuer string
	path   string
	mutex  sync.RWMutex
	keys   map[string]ed25519.PublicKey
}

func NewVerifier(issuer string, keys map[string]ed25519.PublicKey) (*Verifier, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	verificationKeys, err := copyVerificationKeys(keys)
	if issuer == "" || err != nil {
		return nil, errors.New("service principal verifier configuration is invalid")
	}
	return &Verifier{issuer: issuer, keys: verificationKeys}, nil
}

func LoadVerifier(issuer, trustBundlePath string) (*Verifier, error) {
	trustBundlePath = strings.TrimSpace(trustBundlePath)
	keys, err := readTrustBundle(trustBundlePath)
	if err != nil {
		return nil, err
	}
	verifier, err := NewVerifier(issuer, keys)
	if err != nil {
		return nil, err
	}
	verifier.path = trustBundlePath
	return verifier, nil
}

func (verifier *Verifier) Reload() error {
	if verifier == nil || verifier.path == "" {
		return errors.New("service principal trust bundle path is not configured")
	}
	keys, err := readTrustBundle(verifier.path)
	if err != nil {
		return err
	}
	verifier.mutex.Lock()
	verifier.keys = keys
	verifier.mutex.Unlock()
	return nil
}

func (verifier *Verifier) Verify(token, audience string, required Grant, now time.Time) (Principal, error) {
	if verifier == nil || required.normalize().validate() != nil {
		return Principal{}, ErrForbidden
	}
	if token == "" || token != strings.TrimSpace(token) || len(token) > maxTokenBytes {
		return Principal{}, ErrForbidden
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Principal{}, ErrForbidden
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerJSON) > 4<<10 {
		return Principal{}, ErrForbidden
	}
	var header struct {
		Algorithm string   `json:"alg"`
		KeyID     string   `json:"kid"`
		Type      string   `json:"typ"`
		Critical  []string `json:"crit,omitempty"`
	}
	if strictJSON(headerJSON, &header) != nil || header.Algorithm != "EdDSA" || header.Type != "praxis-service+jwt" ||
		!identifierPattern.MatchString(header.KeyID) || len(header.Critical) != 0 {
		return Principal{}, ErrForbidden
	}
	verifier.mutex.RLock()
	verificationKey, trusted := verifier.keys[header.KeyID]
	verificationKey = append(ed25519.PublicKey(nil), verificationKey...)
	verifier.mutex.RUnlock()
	signature, signatureErr := base64.RawURLEncoding.DecodeString(parts[2])
	if !trusted || signatureErr != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(verificationKey, []byte(parts[0]+"."+parts[1]), signature) {
		return Principal{}, ErrForbidden
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadJSON) > 12<<10 {
		return Principal{}, ErrForbidden
	}
	var payload struct {
		Issuer                string   `json:"iss"`
		Subject               string   `json:"sub"`
		Audience              string   `json:"aud"`
		ExpiresAt             int64    `json:"exp"`
		IssuedAt              int64    `json:"iat"`
		NotBefore             int64    `json:"nbf"`
		TokenID               string   `json:"jti"`
		PrincipalType         string   `json:"principal_type"`
		TenantID              string   `json:"tenant_id"`
		ApplicationKey        string   `json:"application_key"`
		WorkloadKeyID         string   `json:"workload_key_id"`
		AuthorizationRevision string   `json:"authorization_revision"`
		Grants                []Grant  `json:"grants"`
		Assurance             string   `json:"acr"`
		Methods               []string `json:"amr"`
	}
	if strictJSON(payloadJSON, &payload) != nil {
		return Principal{}, ErrForbidden
	}
	audience = strings.TrimSpace(audience)
	issuedAt := time.Unix(payload.IssuedAt, 0).UTC()
	notBefore := time.Unix(payload.NotBefore, 0).UTC()
	expiresAt := time.Unix(payload.ExpiresAt, 0).UTC()
	now = now.UTC()
	if payload.Issuer != verifier.issuer || payload.Audience != audience || !identifierPattern.MatchString(audience) ||
		payload.PrincipalType != "service" || payload.Subject != "service:"+payload.ApplicationKey ||
		!identifierPattern.MatchString(payload.TokenID) || !identifierPattern.MatchString(payload.TenantID) ||
		!identifierPattern.MatchString(payload.ApplicationKey) || !identifierPattern.MatchString(payload.WorkloadKeyID) ||
		!authorizationRevisionPattern.MatchString(payload.AuthorizationRevision) || payload.Assurance != WorkloadKeyAssurance ||
		len(payload.Methods) != 1 || payload.Methods[0] != "workload_key" || notBefore != issuedAt ||
		!expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxTokenTTL || now.Before(issuedAt.Add(-maxClockSkew)) || !now.Before(expiresAt) ||
		len(payload.Grants) == 0 || len(payload.Grants) > 16 {
		return Principal{}, ErrForbidden
	}
	previous := ""
	allowed := false
	for index, grant := range payload.Grants {
		grant = grant.normalize()
		key := grant.Resource + "\x00" + grant.Action
		if grant.validate() != nil || index > 0 && key <= previous {
			return Principal{}, ErrForbidden
		}
		previous = key
		payload.Grants[index] = grant
		if grant == required.normalize() {
			allowed = true
		}
	}
	if !allowed {
		return Principal{}, ErrForbidden
	}
	return Principal{
		Issuer: payload.Issuer, Subject: payload.Subject, Audience: payload.Audience, TokenID: payload.TokenID,
		TenantID: payload.TenantID, ApplicationKey: payload.ApplicationKey, WorkloadKeyID: payload.WorkloadKeyID,
		AuthorizationRevision: payload.AuthorizationRevision, Grants: payload.Grants, Assurance: payload.Assurance,
		IssuedAt: issuedAt, ExpiresAt: expiresAt,
	}, nil
}

func copyVerificationKeys(values map[string]ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, errors.New("service principal verification key count is invalid")
	}
	result := make(map[string]ed25519.PublicKey, len(values))
	for keyID, publicKey := range values {
		if !identifierPattern.MatchString(keyID) || len(publicKey) != ed25519.PublicKeySize {
			return nil, errors.New("service principal verification key is invalid")
		}
		result[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	return result, nil
}

func readTrustBundle(path string) (map[string]ed25519.PublicKey, error) {
	content, err := securefile.Read(path, securefile.Policy{Label: "service principal trust bundle", Maximum: maxTrustBundleBytes})
	if err != nil {
		return nil, errors.New("service principal trust bundle is invalid")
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
	if strictJSON(content, &document) != nil || len(document.Keys) == 0 || len(document.Keys) > 16 {
		return nil, errors.New("service principal trust bundle is invalid")
	}
	keys := make(map[string]ed25519.PublicKey, len(document.Keys))
	for _, key := range document.Keys {
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(key.X)
		if key.KeyType != "OKP" || key.Use != "sig" || key.Algorithm != "EdDSA" || key.Curve != "Ed25519" ||
			!identifierPattern.MatchString(key.KeyID) || decodeErr != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, errors.New("service principal trust bundle contains an invalid key")
		}
		if _, duplicate := keys[key.KeyID]; duplicate {
			return nil, errors.New("service principal trust bundle contains a duplicate key")
		}
		keys[key.KeyID] = append(ed25519.PublicKey(nil), decoded...)
	}
	return keys, nil
}

func strictJSON(value []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON value")
	}
	return nil
}
