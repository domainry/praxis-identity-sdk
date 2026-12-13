// Package delegatedaccess verifies short-lived Praxis tokens that preserve a
// human subject while a service account performs one exact operation on that
// subject's behalf.
package delegatedaccess

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/domainry/praxis-identity-sdk/internal/ed25519trust"
	"github.com/domainry/praxis-identity-sdk/internal/strictjson"
)

var ErrForbidden = errors.New("delegated access forbidden")

const (
	TokenType                              = "praxis-delegated-access+jwt"
	PrincipalType                          = "delegated_service"
	Assurance                              = "urn:praxis:assurance:explicit-resource-delegation"
	AuthenticationMethodApplicationService = "application_service_token"
	AuthenticationMethodDelegation         = "resource_delegation"
	MaximumTokenTTL                        = 90 * time.Second
	MaximumClockSkew                       = 30 * time.Second
	maximumTokenBytes                      = 16 << 10
)

var (
	identifierPattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	authorizationRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	capabilitySegmentPattern     = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,127}$`)
)

type Requirement struct {
	Audience    string
	WorkspaceID string
	Resource    string
	Action      string
	Purpose     string
}

func (value Requirement) normalize() Requirement {
	value.Audience = strings.TrimSpace(value.Audience)
	value.WorkspaceID = strings.TrimSpace(value.WorkspaceID)
	value.Resource = strings.TrimSpace(value.Resource)
	value.Action = strings.TrimSpace(value.Action)
	value.Purpose = strings.TrimSpace(value.Purpose)
	return value
}

func (value Requirement) validate() error {
	value = value.normalize()
	if !identifierPattern.MatchString(value.Audience) || !identifierPattern.MatchString(value.WorkspaceID) ||
		!capabilitySegmentPattern.MatchString(value.Resource) || !capabilitySegmentPattern.MatchString(value.Action) ||
		!capabilitySegmentPattern.MatchString(value.Purpose) {
		return ErrForbidden
	}
	return nil
}

type Actor struct {
	Subject               string
	ApplicationKey        string
	CredentialID          string
	AuthorizationRevision string
}

type Principal struct {
	Issuer                string
	Subject               string
	Audience              string
	TokenID               string
	DelegationID          string
	DelegationRevision    string
	TenantID              string
	UserID                string
	WorkspaceID           string
	Resource              string
	Action                string
	Purpose               string
	AuthorizationRevision string
	Actor                 Actor
	Assurance             string
	IssuedAt              time.Time
	ExpiresAt             time.Time
}

func (Principal) String() string { return "[redacted delegated access principal]" }

func (Principal) GoString() string { return "[redacted delegated access principal]" }

func (Principal) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[redacted delegated access principal]")
}

type Verifier struct {
	issuer string
	path   string
	mutex  sync.RWMutex
	keys   map[string]ed25519.PublicKey
}

func NewVerifier(issuer string, keys map[string]ed25519.PublicKey) (*Verifier, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	verificationKeys, err := ed25519trust.Copy(keys)
	if issuer == "" || err != nil {
		return nil, errors.New("delegated access verifier configuration is invalid")
	}
	return &Verifier{issuer: issuer, keys: verificationKeys}, nil
}

func LoadVerifier(issuer, trustBundlePath string) (*Verifier, error) {
	trustBundlePath = strings.TrimSpace(trustBundlePath)
	keys, err := ed25519trust.Read(trustBundlePath, "delegated access trust bundle")
	if err != nil {
		return nil, errors.New("delegated access trust bundle is invalid")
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
		return errors.New("delegated access trust bundle path is not configured")
	}
	keys, err := ed25519trust.Read(verifier.path, "delegated access trust bundle")
	if err != nil {
		return errors.New("delegated access trust bundle is invalid")
	}
	verifier.mutex.Lock()
	verifier.keys = keys
	verifier.mutex.Unlock()
	return nil
}

func (verifier *Verifier) Verify(token string, required Requirement, now time.Time) (Principal, error) {
	required = required.normalize()
	if verifier == nil || required.validate() != nil || token == "" || token != strings.TrimSpace(token) ||
		len(token) > maximumTokenBytes || now.IsZero() {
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
	if strictjson.Decode(headerJSON, &header) != nil || header.Algorithm != "EdDSA" || header.Type != TokenType ||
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
		Issuer                string `json:"iss"`
		Subject               string `json:"sub"`
		Audience              string `json:"aud"`
		ExpiresAt             int64  `json:"exp"`
		IssuedAt              int64  `json:"iat"`
		NotBefore             int64  `json:"nbf"`
		TokenID               string `json:"jti"`
		PrincipalType         string `json:"principal_type"`
		DelegationID          string `json:"delegation_id"`
		DelegationRevision    string `json:"delegation_revision"`
		TenantID              string `json:"tenant_id"`
		UserID                string `json:"user_id"`
		WorkspaceID           string `json:"workspace_id"`
		Resource              string `json:"resource"`
		Action                string `json:"action"`
		Purpose               string `json:"purpose"`
		AuthorizationRevision string `json:"authorization_revision"`
		Actor                 struct {
			Subject               string `json:"sub"`
			ApplicationKey        string `json:"application_key"`
			CredentialID          string `json:"credential_id"`
			AuthorizationRevision string `json:"authorization_revision"`
		} `json:"act"`
		Assurance string   `json:"acr"`
		Methods   []string `json:"amr"`
	}
	if strictjson.Decode(payloadJSON, &payload) != nil {
		return Principal{}, ErrForbidden
	}
	issuedAt := time.Unix(payload.IssuedAt, 0).UTC()
	notBefore := time.Unix(payload.NotBefore, 0).UTC()
	expiresAt := time.Unix(payload.ExpiresAt, 0).UTC()
	now = now.UTC()
	if payload.Issuer != verifier.issuer || payload.Audience != required.Audience ||
		payload.WorkspaceID != required.WorkspaceID || payload.Resource != required.Resource ||
		payload.Action != required.Action || payload.Purpose != required.Purpose ||
		payload.PrincipalType != PrincipalType || payload.Subject != "user:"+payload.UserID ||
		payload.Actor.Subject != "service:"+payload.Actor.ApplicationKey || payload.Assurance != Assurance ||
		len(payload.Methods) != 2 || payload.Methods[0] != AuthenticationMethodApplicationService ||
		payload.Methods[1] != AuthenticationMethodDelegation || notBefore != issuedAt ||
		!expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > MaximumTokenTTL ||
		now.Before(issuedAt.Add(-MaximumClockSkew)) || !now.Before(expiresAt) ||
		!validIdentifiers(payload.TokenID, payload.DelegationID, payload.TenantID, payload.UserID, payload.WorkspaceID,
			payload.Actor.ApplicationKey, payload.Actor.CredentialID) ||
		!authorizationRevisionPattern.MatchString(payload.DelegationRevision) ||
		!authorizationRevisionPattern.MatchString(payload.AuthorizationRevision) ||
		!authorizationRevisionPattern.MatchString(payload.Actor.AuthorizationRevision) ||
		!capabilitySegmentPattern.MatchString(payload.Resource) ||
		!capabilitySegmentPattern.MatchString(payload.Action) ||
		!capabilitySegmentPattern.MatchString(payload.Purpose) {
		return Principal{}, ErrForbidden
	}
	return Principal{
		Issuer: payload.Issuer, Subject: payload.Subject, Audience: payload.Audience, TokenID: payload.TokenID,
		DelegationID: payload.DelegationID, DelegationRevision: payload.DelegationRevision,
		TenantID: payload.TenantID, UserID: payload.UserID, WorkspaceID: payload.WorkspaceID,
		Resource: payload.Resource, Action: payload.Action, Purpose: payload.Purpose,
		AuthorizationRevision: payload.AuthorizationRevision,
		Actor: Actor{Subject: payload.Actor.Subject, ApplicationKey: payload.Actor.ApplicationKey,
			CredentialID: payload.Actor.CredentialID, AuthorizationRevision: payload.Actor.AuthorizationRevision},
		Assurance: payload.Assurance, IssuedAt: issuedAt, ExpiresAt: expiresAt,
	}, nil
}

func validIdentifiers(values ...string) bool {
	for _, value := range values {
		if !identifierPattern.MatchString(value) {
			return false
		}
	}
	return true
}
