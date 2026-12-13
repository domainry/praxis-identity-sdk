package runtimeidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/domainry/praxis-identity-sdk/internal/ed25519trust"
	"github.com/domainry/praxis-identity-sdk/internal/strictjson"
)

var ErrForbidden = errors.New("runtime principal forbidden")

const (
	RuntimeKeyAssurance = "urn:praxis:assurance:runtime-key-possession"
	maxTokenBytes       = 16 << 10
	maxAccessTokenTTL   = time.Hour
	maxProofAge         = time.Minute
	maxClockSkew        = 30 * time.Second
)

var (
	identifierPattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	authorizationRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	capabilityPattern            = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,127}$`)
)

type CapabilityGrant struct {
	Capability string   `json:"capability"`
	DataScopes []string `json:"data_scopes"`
}

type AuthorizationSnapshot struct {
	AuthorizationRevision string            `json:"authorization_revision"`
	OrgID                 string            `json:"org_id,omitempty"`
	OrgScopeIDs           []string          `json:"org_scope_ids,omitempty"`
	SupportOrgID          string            `json:"support_org_id,omitempty"`
	SupportOrgScopeIDs    []string          `json:"support_org_scope_ids,omitempty"`
	ReportingScopeUserIDs []string          `json:"reporting_scope_user_ids,omitempty"`
	Grants                []CapabilityGrant `json:"grants"`
}

type Principal struct {
	Issuer              string
	Subject             string
	Audience            string
	TokenID             string
	TenantID            string
	UserID              string
	RuntimeID           string
	ExecutionProfile    string
	NodeID              string
	ImageDigest         string
	FencingRevision     string
	Authorization       AuthorizationSnapshot
	Assurance           string
	PublicKeyThumbprint string
	IssuedAt            time.Time
	ExpiresAt           time.Time
}

func (principal Principal) Grant(capability string) (CapabilityGrant, bool) {
	capability = strings.TrimSpace(capability)
	for _, grant := range principal.Authorization.Grants {
		if grant.Capability == capability {
			return grant, true
		}
	}
	return CapabilityGrant{}, false
}

type ReplayStore interface {
	Consume(ctx context.Context, key string, now, expiresAt time.Time) (bool, error)
}

type MemoryReplayStore struct {
	mutex      sync.Mutex
	maxEntries int
	entries    map[string]time.Time
}

func NewMemoryReplayStore(maxEntries int) (*MemoryReplayStore, error) {
	if maxEntries < 1 || maxEntries > 1_000_000 {
		return nil, errors.New("runtime DPoP replay store capacity is invalid")
	}
	return &MemoryReplayStore{maxEntries: maxEntries, entries: make(map[string]time.Time)}, nil
}

func (store *MemoryReplayStore) Consume(ctx context.Context, key string, now, expiresAt time.Time) (bool, error) {
	if store == nil || key == "" || len(key) > 256 || now.IsZero() || !expiresAt.After(now) {
		return false, errors.New("runtime DPoP replay input is invalid")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	store.mutex.Lock()
	defer store.mutex.Unlock()
	now = now.UTC()
	if existing, found := store.entries[key]; found && existing.After(now) {
		return false, nil
	}
	for candidate, expiry := range store.entries {
		if !expiry.After(now) {
			delete(store.entries, candidate)
		}
	}
	if len(store.entries) >= store.maxEntries {
		return false, errors.New("runtime DPoP replay store is full")
	}
	store.entries[key] = expiresAt.UTC()
	return true, nil
}

type Verifier struct {
	issuer               string
	path                 string
	replay               ReplayStore
	developmentHTTPHosts map[string]struct{}
	mutex                sync.RWMutex
	keys                 map[string]ed25519.PublicKey
}

type VerifierOptions struct {
	Development          bool
	DevelopmentHTTPHosts []string
}

func NewVerifier(issuer string, keys map[string]ed25519.PublicKey, replay ReplayStore) (*Verifier, error) {
	return NewVerifierWithOptions(issuer, keys, replay, VerifierOptions{})
}

func NewVerifierWithOptions(
	issuer string,
	keys map[string]ed25519.PublicKey,
	replay ReplayStore,
	options VerifierOptions,
) (*Verifier, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	verificationKeys, err := ed25519trust.Copy(keys)
	developmentHTTPHosts, hostErr := normalizeDevelopmentHTTPHosts(options)
	if issuer == "" || err != nil || hostErr != nil || replay == nil {
		return nil, errors.New("runtime principal verifier configuration is invalid")
	}
	return &Verifier{
		issuer: issuer, keys: verificationKeys, replay: replay,
		developmentHTTPHosts: developmentHTTPHosts,
	}, nil
}

func LoadVerifier(issuer, trustBundlePath string, replay ReplayStore) (*Verifier, error) {
	return LoadVerifierWithOptions(issuer, trustBundlePath, replay, VerifierOptions{})
}

func LoadVerifierWithOptions(
	issuer string,
	trustBundlePath string,
	replay ReplayStore,
	options VerifierOptions,
) (*Verifier, error) {
	trustBundlePath = strings.TrimSpace(trustBundlePath)
	keys, err := readTrustBundle(trustBundlePath)
	if err != nil {
		return nil, err
	}
	verifier, err := NewVerifierWithOptions(issuer, keys, replay, options)
	if err != nil {
		return nil, err
	}
	verifier.path = trustBundlePath
	return verifier, nil
}

func (verifier *Verifier) Reload() error {
	if verifier == nil || verifier.path == "" {
		return errors.New("runtime principal trust bundle path is not configured")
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

func (verifier *Verifier) VerifyRequest(
	ctx context.Context,
	accessToken string,
	proof string,
	method string,
	targetURI string,
	audience string,
	requiredCapability string,
	now time.Time,
) (Principal, error) {
	if verifier == nil || verifier.replay == nil || ctx == nil {
		return Principal{}, ErrForbidden
	}
	principal, err := verifier.verifyAccessToken(accessToken, audience, requiredCapability, now)
	if err != nil {
		return Principal{}, ErrForbidden
	}
	proofClaims, err := verifyProof(
		proof, accessToken, method, targetURI, principal.PublicKeyThumbprint, now,
		verifier.developmentHTTPHosts,
	)
	if err != nil {
		return Principal{}, ErrForbidden
	}
	replayKey := principal.PublicKeyThumbprint + "\x00" + proofClaims.TokenID
	consumed, err := verifier.replay.Consume(ctx, replayKey, now.UTC(), proofClaims.ExpiresAt)
	if err != nil || !consumed {
		return Principal{}, ErrForbidden
	}
	return principal, nil
}

func (verifier *Verifier) verifyAccessToken(token, audience, requiredCapability string, now time.Time) (Principal, error) {
	if token == "" || token != strings.TrimSpace(token) || len(token) > maxTokenBytes ||
		!identifierPattern.MatchString(strings.TrimSpace(audience)) || !capabilityPattern.MatchString(strings.TrimSpace(requiredCapability)) {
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
	if strictjson.Decode(headerJSON, &header) != nil || header.Algorithm != "EdDSA" || header.Type != "praxis-runtime+jwt" ||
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
		Issuer           string                `json:"iss"`
		Subject          string                `json:"sub"`
		Audience         string                `json:"aud"`
		ExpiresAt        int64                 `json:"exp"`
		IssuedAt         int64                 `json:"iat"`
		NotBefore        int64                 `json:"nbf"`
		TokenID          string                `json:"jti"`
		PrincipalType    string                `json:"principal_type"`
		TenantID         string                `json:"tenant_id"`
		UserID           string                `json:"user_id"`
		RuntimeID        string                `json:"runtime_id"`
		ExecutionProfile string                `json:"execution_profile"`
		NodeID           string                `json:"node_id"`
		ImageDigest      string                `json:"image_digest"`
		FencingRevision  string                `json:"fencing_revision"`
		Authorization    AuthorizationSnapshot `json:"authorization"`
		Assurance        string                `json:"acr"`
		Methods          []string              `json:"amr"`
		Confirmation     struct {
			Thumbprint string `json:"jkt"`
		} `json:"cnf"`
	}
	if strictjson.Decode(payloadJSON, &payload) != nil {
		return Principal{}, ErrForbidden
	}
	issuedAt := time.Unix(payload.IssuedAt, 0).UTC()
	notBefore := time.Unix(payload.NotBefore, 0).UTC()
	expiresAt := time.Unix(payload.ExpiresAt, 0).UTC()
	now = now.UTC()
	tokenID, tokenIDErr := base64.RawURLEncoding.DecodeString(payload.TokenID)
	thumbprint, thumbprintErr := base64.RawURLEncoding.DecodeString(payload.Confirmation.Thumbprint)
	authorization, authorizationErr := normalizeAuthorization(payload.Authorization)
	if payload.Issuer != verifier.issuer || payload.Audience != strings.TrimSpace(audience) ||
		payload.PrincipalType != "runtime" || payload.Subject != "runtime:"+payload.RuntimeID || tokenIDErr != nil || len(tokenID) != 16 ||
		!identifierPattern.MatchString(payload.TenantID) || !identifierPattern.MatchString(payload.UserID) ||
		!identifierPattern.MatchString(payload.RuntimeID) || !identifierPattern.MatchString(payload.ExecutionProfile) ||
		!identifierPattern.MatchString(payload.NodeID) || !validImageDigest(payload.ImageDigest) || !validFencingRevision(payload.FencingRevision) ||
		thumbprintErr != nil || len(thumbprint) != sha256.Size || authorizationErr != nil || payload.Assurance != RuntimeKeyAssurance ||
		len(payload.Methods) != 2 || payload.Methods[0] != "bootstrap_secret" || payload.Methods[1] != "runtime_key" ||
		notBefore != issuedAt || now.Before(issuedAt.Add(-maxClockSkew)) || issuedAt.After(now.Add(maxClockSkew)) ||
		!now.Before(expiresAt) || !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxAccessTokenTTL {
		return Principal{}, ErrForbidden
	}
	if _, allowed := grantForCapability(authorization.Grants, requiredCapability); !allowed {
		return Principal{}, ErrForbidden
	}
	return Principal{
		Issuer: payload.Issuer, Subject: payload.Subject, Audience: payload.Audience, TokenID: payload.TokenID,
		TenantID: payload.TenantID, UserID: payload.UserID, RuntimeID: payload.RuntimeID, ExecutionProfile: payload.ExecutionProfile,
		NodeID: payload.NodeID, ImageDigest: payload.ImageDigest, FencingRevision: payload.FencingRevision,
		Authorization: authorization, Assurance: payload.Assurance, PublicKeyThumbprint: payload.Confirmation.Thumbprint,
		IssuedAt: issuedAt, ExpiresAt: expiresAt,
	}, nil
}

type proofClaims struct {
	TokenID   string
	ExpiresAt time.Time
}

func verifyProof(
	proof string,
	accessToken string,
	method string,
	targetURI string,
	accessTokenThumbprint string,
	now time.Time,
	developmentHTTPHosts map[string]struct{},
) (proofClaims, error) {
	if proof == "" || proof != strings.TrimSpace(proof) || len(proof) > maxTokenBytes || method == "" ||
		strings.TrimSpace(method) != method || accessTokenThumbprint == "" {
		return proofClaims{}, ErrForbidden
	}
	canonicalTarget, err := canonicalTargetURI(targetURI, developmentHTTPHosts)
	if err != nil || canonicalTarget != targetURI {
		return proofClaims{}, ErrForbidden
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return proofClaims{}, ErrForbidden
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerJSON) > 4<<10 {
		return proofClaims{}, ErrForbidden
	}
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
		JWK       struct {
			KeyType   string `json:"kty"`
			Curve     string `json:"crv"`
			X         string `json:"x"`
			Use       string `json:"use,omitempty"`
			Algorithm string `json:"alg,omitempty"`
			KeyID     string `json:"kid,omitempty"`
		} `json:"jwk"`
		Critical []string `json:"crit,omitempty"`
	}
	if strictjson.Decode(headerJSON, &header) != nil || header.Algorithm != "EdDSA" || header.Type != "dpop+jwt" ||
		header.JWK.KeyType != "OKP" || header.JWK.Curve != "Ed25519" ||
		(header.JWK.Use != "" && header.JWK.Use != "sig") || (header.JWK.Algorithm != "" && header.JWK.Algorithm != "EdDSA") ||
		(header.JWK.KeyID != "" && !identifierPattern.MatchString(header.JWK.KeyID)) || len(header.Critical) != 0 {
		return proofClaims{}, ErrForbidden
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(header.JWK.X)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return proofClaims{}, ErrForbidden
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(publicKey), []byte(parts[0]+"."+parts[1]), signature) {
		return proofClaims{}, ErrForbidden
	}
	canonicalJWK := `{"crv":"Ed25519","kty":"OKP","x":"` + header.JWK.X + `"}`
	thumbprintDigest := sha256.Sum256([]byte(canonicalJWK))
	thumbprint := base64.RawURLEncoding.EncodeToString(thumbprintDigest[:])
	if thumbprint != accessTokenThumbprint {
		return proofClaims{}, ErrForbidden
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadJSON) > 4<<10 {
		return proofClaims{}, ErrForbidden
	}
	var payload struct {
		TokenID   string `json:"jti"`
		Method    string `json:"htm"`
		TargetURI string `json:"htu"`
		IssuedAt  int64  `json:"iat"`
		TokenHash string `json:"ath"`
	}
	if strictjson.Decode(payloadJSON, &payload) != nil {
		return proofClaims{}, ErrForbidden
	}
	proofTokenID, err := base64.RawURLEncoding.DecodeString(payload.TokenID)
	proofTarget, targetErr := canonicalTargetURI(payload.TargetURI, developmentHTTPHosts)
	issuedAt := time.Unix(payload.IssuedAt, 0).UTC()
	now = now.UTC()
	accessTokenDigest := sha256.Sum256([]byte(accessToken))
	expectedTokenHash := base64.RawURLEncoding.EncodeToString(accessTokenDigest[:])
	if err != nil || len(proofTokenID) < 12 || len(proofTokenID) > 64 || payload.Method != method ||
		targetErr != nil || proofTarget != canonicalTarget || payload.TargetURI != proofTarget || payload.TokenHash != expectedTokenHash ||
		issuedAt.After(now.Add(maxClockSkew)) || issuedAt.Before(now.Add(-maxProofAge)) {
		return proofClaims{}, ErrForbidden
	}
	return proofClaims{TokenID: payload.TokenID, ExpiresAt: issuedAt.Add(maxProofAge + maxClockSkew)}, nil
}

func canonicalTargetURI(value string, developmentHTTPHosts map[string]struct{}) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || value != strings.TrimSpace(value) || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil ||
		parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", ErrForbidden
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", ErrForbidden
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" || strings.ContainsAny(hostname, "\x00\r\n") {
		return "", ErrForbidden
	}
	if scheme == "http" && !localHost(hostname) {
		if _, allowed := developmentHTTPHosts[hostname]; !allowed {
			return "", ErrForbidden
		}
	}
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", ErrForbidden
		}
		host = net.JoinHostPort(hostname, port)
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\x00\r\n") {
		return "", ErrForbidden
	}
	return scheme + "://" + host + path, nil
}

func normalizeDevelopmentHTTPHosts(options VerifierOptions) (map[string]struct{}, error) {
	if len(options.DevelopmentHTTPHosts) > 16 || !options.Development && len(options.DevelopmentHTTPHosts) != 0 {
		return nil, ErrForbidden
	}
	hosts := make(map[string]struct{}, len(options.DevelopmentHTTPHosts))
	for _, value := range options.DevelopmentHTTPHosts {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if host == "" || len(host) > 253 || net.ParseIP(host) != nil || localHost(host) {
			return nil, ErrForbidden
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, ErrForbidden
			}
			for _, character := range label {
				if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
					continue
				}
				return nil, ErrForbidden
			}
		}
		if _, duplicate := hosts[host]; duplicate {
			return nil, ErrForbidden
		}
		hosts[host] = struct{}{}
	}
	return hosts, nil
}

func normalizeAuthorization(value AuthorizationSnapshot) (AuthorizationSnapshot, error) {
	value.AuthorizationRevision = strings.TrimSpace(value.AuthorizationRevision)
	value.OrgID = strings.TrimSpace(value.OrgID)
	value.SupportOrgID = strings.TrimSpace(value.SupportOrgID)
	if !authorizationRevisionPattern.MatchString(value.AuthorizationRevision) || len(value.Grants) == 0 || len(value.Grants) > 32 {
		return AuthorizationSnapshot{}, ErrForbidden
	}
	for _, identity := range []string{value.OrgID, value.SupportOrgID} {
		if identity != "" && !identifierPattern.MatchString(identity) {
			return AuthorizationSnapshot{}, ErrForbidden
		}
	}
	for _, identities := range [][]string{value.OrgScopeIDs, value.SupportOrgScopeIDs, value.ReportingScopeUserIDs} {
		for _, identity := range identities {
			if !identifierPattern.MatchString(identity) {
				return AuthorizationSnapshot{}, ErrForbidden
			}
		}
	}
	if !strictSortedIdentities(value.OrgScopeIDs) || !strictSortedIdentities(value.SupportOrgScopeIDs) || !strictSortedIdentities(value.ReportingScopeUserIDs) {
		return AuthorizationSnapshot{}, ErrForbidden
	}
	previousCapability := ""
	for index, grant := range value.Grants {
		grant.Capability = strings.TrimSpace(grant.Capability)
		if !capabilityPattern.MatchString(grant.Capability) || index > 0 && grant.Capability <= previousCapability ||
			len(grant.DataScopes) == 0 || len(grant.DataScopes) > 5 {
			return AuthorizationSnapshot{}, ErrForbidden
		}
		previousCapability = grant.Capability
		previousScope := ""
		for scopeIndex, scope := range grant.DataScopes {
			if !validDataScope(scope) || scopeIndex > 0 && scope <= previousScope {
				return AuthorizationSnapshot{}, ErrForbidden
			}
			previousScope = scope
		}
		value.Grants[index] = grant
	}
	return value, nil
}

func strictSortedIdentities(values []string) bool {
	return slices.IsSorted(values) && len(slices.Compact(append([]string(nil), values...))) == len(values)
}

func grantForCapability(grants []CapabilityGrant, capability string) (CapabilityGrant, bool) {
	for _, grant := range grants {
		if grant.Capability == capability {
			return grant, true
		}
	}
	return CapabilityGrant{}, false
}

func validDataScope(value string) bool {
	switch value {
	case "all", "owner", "org", "org_child", "target_org":
		return true
	default:
		return false
	}
}

func validImageDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	for _, character := range strings.TrimPrefix(value, "sha256:") {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

func validFencingRevision(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.TrimSpace(value)
}

func localHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func readTrustBundle(path string) (map[string]ed25519.PublicKey, error) {
	keys, err := ed25519trust.Read(path, "runtime principal trust bundle")
	if err != nil {
		return nil, errors.New("runtime principal trust bundle is invalid")
	}
	return keys, nil
}
