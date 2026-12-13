package serviceidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	runtimeBootstrapPath       = "/praxis/internal/runtime-bootstraps"
	runtimeIntrospectionPath   = "/praxis/internal/runtime-principals/introspect"
	runtimeRevocationPath      = "/praxis/internal/runtime-principals/revoke"
	connectionTicketPath       = "/praxis/internal/connection-tickets"
	runtimeIdentityAudience    = "praxis-identity"
	maximumRuntimeResponseSize = 64 << 10
	maximumBootstrapTTL        = 5 * time.Minute
	maximumConnectionTicketTTL = 2 * time.Minute
)

var (
	ErrRuntimeIdentity        = errors.New("runtime identity request failed")
	imageDigestPattern        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	authorizationValuePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
)

func RuntimeFencingToken(runtimeID, runtimeOwnerKey string, revision uint64) (string, error) {
	runtimeID = strings.TrimSpace(runtimeID)
	runtimeOwnerKey = strings.TrimSpace(runtimeOwnerKey)
	if !identifierPattern.MatchString(runtimeID) || !identifierPattern.MatchString(runtimeOwnerKey) || revision == 0 {
		return "", ErrRuntimeIdentity
	}
	return "praxis-runtime-fencing-v1:" + runtimeID + ":" + runtimeOwnerKey + ":" + strconv.FormatUint(revision, 10), nil
}

func RuntimeFencingRevision(token string) (string, error) {
	token = strings.TrimSpace(token)
	if len(token) < 16 || len(token) > 256 || strings.ContainsAny(token, "\x00\r\n") {
		return "", ErrRuntimeIdentity
	}
	digest := sha256.Sum256([]byte("praxis-runtime-fencing-revision-v1\x00" + token))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

type RuntimeBootstrapRequest struct {
	TenantID         string
	UserID           string
	RuntimeID        string
	ExecutionProfile string
	NodeID           string
	ImageDigest      string
	FencingToken     string
	Audience         string
	Capabilities     []string
	TTL              time.Duration
}

type RuntimeBootstrapCredential struct {
	IdentityEndpoint string
	BootstrapID      string
	BootstrapSecret  string
	Audience         string
	ExecutionProfile string
	ExpiresAt        time.Time
}

func (value RuntimeBootstrapCredential) String() string {
	return "serviceidentity.RuntimeBootstrapCredential{bootstrap_secret:[redacted]}"
}

func (value RuntimeBootstrapCredential) GoString() string { return value.String() }

type RuntimeCapabilityGrant struct {
	Capability string   `json:"capability"`
	DataScopes []string `json:"data_scopes"`
}

type RuntimePrincipalIntrospection struct {
	Active                bool
	ExpiresAt             time.Time
	TenantID              string
	UserID                string
	RuntimeID             string
	ExecutionProfile      string
	NodeID                string
	ImageDigest           string
	Audience              string
	FencingRevision       string
	AuthorizationRevision string
	CapabilityGrants      []RuntimeCapabilityGrant
	OrgID                 string
	OrgScopeIDs           []string
	SupportOrgID          string
	SupportOrgScopeIDs    []string
	ReportingScopeUserIDs []string
	Assurance             string
	PublicKeyThumbprint   string
}

type RuntimePrincipalRevocation struct {
	TenantID     string
	RuntimeID    string
	FencingToken string
}

func (value RuntimePrincipalRevocation) String() string {
	return "serviceidentity.RuntimePrincipalRevocation{fencing_token:[redacted]}"
}

func (value RuntimePrincipalRevocation) GoString() string { return value.String() }

type ConnectionTicketRequest struct {
	TenantID           string
	RuntimeAccessToken string
	RuntimeAudience    string
	Audience           string
	RouteID            string
	Purpose            string
	ProofKeyThumbprint string
	TTL                time.Duration
}

type ConnectionTicket struct {
	AccessToken           string
	ExpiresAt             time.Time
	TenantID              string
	UserID                string
	RuntimeID             string
	ExecutionProfile      string
	NodeID                string
	Audience              string
	RouteID               string
	Purpose               string
	AuthorizationRevision string
	ProofKeyThumbprint    string
}

func (value ConnectionTicket) String() string {
	return "serviceidentity.ConnectionTicket{access_token:[redacted]}"
}

func (value ConnectionTicket) GoString() string { return value.String() }

func (client *Client) IssueRuntimeBootstrap(ctx context.Context, input RuntimeBootstrapRequest) (RuntimeBootstrapCredential, error) {
	input = normalizeRuntimeBootstrapRequest(input)
	if client == nil || ctx == nil || !validRuntimeBootstrapRequest(input) {
		return RuntimeBootstrapCredential{}, ErrRuntimeIdentity
	}
	token, err := client.Token(ctx, input.TenantID, runtimeIdentityAudience, []Grant{{Resource: "runtime_identity_bootstrap", Action: "create"}})
	if err != nil {
		return RuntimeBootstrapCredential{}, ErrRuntimeIdentity
	}
	request := struct {
		TenantID         string   `json:"tenant_id"`
		UserID           string   `json:"user_id"`
		RuntimeID        string   `json:"runtime_id"`
		ExecutionProfile string   `json:"execution_profile"`
		NodeID           string   `json:"node_id"`
		ImageDigest      string   `json:"image_digest"`
		FencingToken     string   `json:"fencing_token"`
		Audience         string   `json:"audience"`
		Capabilities     []string `json:"capabilities"`
		ExpiresInSeconds int64    `json:"expires_in_seconds"`
	}{
		TenantID: input.TenantID, UserID: input.UserID, RuntimeID: input.RuntimeID,
		ExecutionProfile: input.ExecutionProfile, NodeID: input.NodeID, ImageDigest: input.ImageDigest,
		FencingToken: input.FencingToken, Audience: input.Audience, Capabilities: input.Capabilities,
		ExpiresInSeconds: int64(input.TTL / time.Second),
	}
	var response struct {
		BootstrapID     string    `json:"bootstrap_id"`
		BootstrapSecret string    `json:"bootstrap_secret"`
		ExpiresAt       time.Time `json:"expires_at"`
	}
	if err := client.postRuntimeIdentityJSON(ctx, token, runtimeBootstrapPath, http.StatusCreated, request, &response); err != nil {
		return RuntimeBootstrapCredential{}, err
	}
	response.ExpiresAt = response.ExpiresAt.UTC()
	now := client.now().UTC()
	if response.BootstrapID != strings.TrimSpace(response.BootstrapID) || !identifierPattern.MatchString(response.BootstrapID) ||
		response.BootstrapSecret != strings.TrimSpace(response.BootstrapSecret) || response.BootstrapSecret == "" || len(response.BootstrapSecret) > maxTokenBytes ||
		strings.ContainsAny(response.BootstrapSecret, " \t\r\n") || !response.ExpiresAt.After(now) || response.ExpiresAt.After(now.Add(input.TTL+maxClockSkew)) {
		return RuntimeBootstrapCredential{}, ErrRuntimeIdentity
	}
	return RuntimeBootstrapCredential{
		IdentityEndpoint: client.endpoint.String() + "/praxis/public/runtime-principals/exchange",
		BootstrapID:      response.BootstrapID, BootstrapSecret: response.BootstrapSecret,
		Audience: input.Audience, ExecutionProfile: input.ExecutionProfile, ExpiresAt: response.ExpiresAt,
	}, nil
}

func (client *Client) IntrospectRuntimePrincipal(ctx context.Context, tenantID, accessToken, audience string) (RuntimePrincipalIntrospection, error) {
	tenantID = strings.TrimSpace(tenantID)
	audience = strings.TrimSpace(audience)
	if client == nil || ctx == nil || !identifierPattern.MatchString(tenantID) || !identifierPattern.MatchString(audience) ||
		accessToken != strings.TrimSpace(accessToken) || accessToken == "" || len(accessToken) > maxTokenBytes || strings.ContainsAny(accessToken, " \t\r\n") {
		return RuntimePrincipalIntrospection{}, ErrRuntimeIdentity
	}
	token, err := client.Token(ctx, tenantID, runtimeIdentityAudience, []Grant{{Resource: "runtime_identity_principal", Action: "introspect"}})
	if err != nil {
		return RuntimePrincipalIntrospection{}, ErrRuntimeIdentity
	}
	request := struct {
		AccessToken string `json:"access_token"`
		Audience    string `json:"audience"`
	}{AccessToken: accessToken, Audience: audience}
	var response runtimePrincipalIntrospectionResponse
	if err := client.postRuntimeIdentityJSON(ctx, token, runtimeIntrospectionPath, http.StatusOK, request, &response); err != nil {
		return RuntimePrincipalIntrospection{}, err
	}
	if !response.Active {
		return RuntimePrincipalIntrospection{Active: false}, nil
	}
	result := response.toPublic()
	if result.TenantID != tenantID || result.Audience != audience || result.ExpiresAt.IsZero() || !result.ExpiresAt.After(client.now().UTC()) ||
		!validRuntimePrincipalIntrospection(result) {
		return RuntimePrincipalIntrospection{}, ErrRuntimeIdentity
	}
	return result, nil
}

func (client *Client) RevokeRuntimePrincipal(ctx context.Context, input RuntimePrincipalRevocation) error {
	input.TenantID = strings.TrimSpace(input.TenantID)
	input.RuntimeID = strings.TrimSpace(input.RuntimeID)
	if client == nil || ctx == nil || !identifierPattern.MatchString(input.TenantID) ||
		!identifierPattern.MatchString(input.RuntimeID) || len(input.FencingToken) < 16 || len(input.FencingToken) > 256 ||
		input.FencingToken != strings.TrimSpace(input.FencingToken) || strings.ContainsAny(input.FencingToken, "\x00\r\n") {
		return ErrRuntimeIdentity
	}
	if _, err := RuntimeFencingRevision(input.FencingToken); err != nil {
		return ErrRuntimeIdentity
	}
	token, err := client.Token(ctx, input.TenantID, runtimeIdentityAudience, []Grant{{Resource: "runtime_identity_principal", Action: "revoke"}})
	if err != nil {
		return ErrRuntimeIdentity
	}
	request := struct {
		TenantID     string `json:"tenant_id"`
		RuntimeID    string `json:"runtime_id"`
		FencingToken string `json:"fencing_token"`
	}{TenantID: input.TenantID, RuntimeID: input.RuntimeID, FencingToken: input.FencingToken}
	return client.postRuntimeIdentityNoContent(ctx, token, runtimeRevocationPath, request)
}

func (client *Client) IssueConnectionTicket(ctx context.Context, input ConnectionTicketRequest) (ConnectionTicket, error) {
	input.TenantID = strings.TrimSpace(input.TenantID)
	input.RuntimeAudience = strings.TrimSpace(input.RuntimeAudience)
	input.Audience = strings.TrimSpace(input.Audience)
	input.RouteID = strings.TrimSpace(input.RouteID)
	input.Purpose = strings.TrimSpace(input.Purpose)
	input.ProofKeyThumbprint = strings.TrimSpace(input.ProofKeyThumbprint)
	if client == nil || ctx == nil || !identifierPattern.MatchString(input.TenantID) || !identifierPattern.MatchString(input.RuntimeAudience) ||
		!identifierPattern.MatchString(input.Audience) || !identifierPattern.MatchString(input.RouteID) || !identifierPattern.MatchString(input.Purpose) ||
		!validPublicKeyThumbprint(input.ProofKeyThumbprint) ||
		input.RuntimeAccessToken != strings.TrimSpace(input.RuntimeAccessToken) || input.RuntimeAccessToken == "" || len(input.RuntimeAccessToken) > maxTokenBytes || strings.ContainsAny(input.RuntimeAccessToken, " \t\r\n") ||
		input.TTL < time.Second || input.TTL > maximumConnectionTicketTTL || input.TTL%time.Second != 0 {
		return ConnectionTicket{}, ErrRuntimeIdentity
	}
	token, err := client.Token(ctx, input.TenantID, runtimeIdentityAudience, []Grant{{Resource: "connection_ticket", Action: "create"}})
	if err != nil {
		return ConnectionTicket{}, ErrRuntimeIdentity
	}
	request := struct {
		RuntimeAccessToken string `json:"runtime_access_token"`
		RuntimeAudience    string `json:"runtime_audience"`
		Audience           string `json:"audience"`
		RouteID            string `json:"route_id"`
		Purpose            string `json:"purpose"`
		ProofKeyThumbprint string `json:"proof_key_thumbprint"`
		ExpiresInSeconds   int64  `json:"expires_in_seconds"`
	}{
		RuntimeAccessToken: input.RuntimeAccessToken, RuntimeAudience: input.RuntimeAudience,
		Audience: input.Audience, RouteID: input.RouteID, Purpose: input.Purpose,
		ProofKeyThumbprint: input.ProofKeyThumbprint, ExpiresInSeconds: int64(input.TTL / time.Second),
	}
	var response struct {
		AccessToken           string    `json:"access_token"`
		TokenType             string    `json:"token_type"`
		ExpiresAt             time.Time `json:"expires_at"`
		TenantID              string    `json:"tenant_id"`
		UserID                string    `json:"user_id"`
		RuntimeID             string    `json:"runtime_id"`
		ExecutionProfile      string    `json:"execution_profile"`
		NodeID                string    `json:"node_id"`
		Audience              string    `json:"audience"`
		RouteID               string    `json:"route_id"`
		Purpose               string    `json:"purpose"`
		AuthorizationRevision string    `json:"authorization_revision"`
		ProofKeyThumbprint    string    `json:"proof_key_thumbprint"`
	}
	if err := client.postRuntimeIdentityJSON(ctx, token, connectionTicketPath, http.StatusCreated, request, &response); err != nil {
		return ConnectionTicket{}, err
	}
	result := ConnectionTicket{
		AccessToken: response.AccessToken, ExpiresAt: response.ExpiresAt.UTC(), TenantID: response.TenantID, UserID: response.UserID,
		RuntimeID: response.RuntimeID, ExecutionProfile: response.ExecutionProfile, NodeID: response.NodeID, Audience: response.Audience,
		RouteID: response.RouteID, Purpose: response.Purpose, AuthorizationRevision: response.AuthorizationRevision,
		ProofKeyThumbprint: response.ProofKeyThumbprint,
	}
	if response.TokenType != "Bearer" || result.TenantID != input.TenantID || result.Audience != input.Audience || result.RouteID != input.RouteID ||
		result.Purpose != input.Purpose || result.ProofKeyThumbprint != input.ProofKeyThumbprint || result.AccessToken == "" || len(result.AccessToken) > maxTokenBytes || strings.ContainsAny(result.AccessToken, " \t\r\n") ||
		!result.ExpiresAt.After(client.now().UTC()) || !validConnectionTicket(result) {
		return ConnectionTicket{}, ErrRuntimeIdentity
	}
	return result, nil
}

func (client *Client) postRuntimeIdentityJSON(ctx context.Context, token Token, path string, expectedStatus int, input, output any) error {
	body, err := json.Marshal(input)
	if err != nil || len(body) == 0 || len(body) > maximumRuntimeResponseSize {
		clear(body)
		return ErrRuntimeIdentity
	}
	defer clear(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint.String()+path, bytes.NewReader(body))
	if err != nil {
		return ErrRuntimeIdentity
	}
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return ErrRuntimeIdentity
	}
	defer response.Body.Close()
	if response.StatusCode != expectedStatus || !exactJSONContentType(response.Header.Get("Content-Type")) || response.ContentLength > maximumRuntimeResponseSize {
		_, _ = io.CopyN(io.Discard, response.Body, 4096)
		return ErrRuntimeIdentity
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumRuntimeResponseSize+1))
	if err != nil || len(content) == 0 || len(content) > maximumRuntimeResponseSize {
		clear(content)
		return ErrRuntimeIdentity
	}
	defer clear(content)
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ErrRuntimeIdentity
	}
	return nil
}

func (client *Client) postRuntimeIdentityNoContent(ctx context.Context, token Token, path string, input any) error {
	body, err := json.Marshal(input)
	if err != nil || len(body) == 0 || len(body) > maximumRuntimeResponseSize {
		clear(body)
		return ErrRuntimeIdentity
	}
	defer clear(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint.String()+path, bytes.NewReader(body))
	if err != nil {
		return ErrRuntimeIdentity
	}
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return ErrRuntimeIdentity
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.ContentLength > 0 || response.Header.Get("Content-Encoding") != "" {
		_, _ = io.CopyN(io.Discard, response.Body, 4096)
		return ErrRuntimeIdentity
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, 1))
	if err != nil || len(content) != 0 {
		clear(content)
		return ErrRuntimeIdentity
	}
	return nil
}

type runtimePrincipalIntrospectionResponse struct {
	Active                bool                     `json:"active"`
	ExpiresAt             time.Time                `json:"expires_at,omitempty"`
	TenantID              string                   `json:"tenant_id,omitempty"`
	UserID                string                   `json:"user_id,omitempty"`
	RuntimeID             string                   `json:"runtime_id,omitempty"`
	ExecutionProfile      string                   `json:"execution_profile,omitempty"`
	NodeID                string                   `json:"node_id,omitempty"`
	ImageDigest           string                   `json:"image_digest,omitempty"`
	Audience              string                   `json:"audience,omitempty"`
	FencingRevision       string                   `json:"fencing_revision,omitempty"`
	AuthorizationRevision string                   `json:"authorization_revision,omitempty"`
	CapabilityGrants      []RuntimeCapabilityGrant `json:"capability_grants,omitempty"`
	OrgID                 string                   `json:"org_id,omitempty"`
	OrgScopeIDs           []string                 `json:"org_scope_ids,omitempty"`
	SupportOrgID          string                   `json:"support_org_id,omitempty"`
	SupportOrgScopeIDs    []string                 `json:"support_org_scope_ids,omitempty"`
	ReportingScopeUserIDs []string                 `json:"reporting_scope_user_ids,omitempty"`
	Assurance             string                   `json:"assurance,omitempty"`
	PublicKeyThumbprint   string                   `json:"public_key_thumbprint,omitempty"`
}

func (value runtimePrincipalIntrospectionResponse) toPublic() RuntimePrincipalIntrospection {
	return RuntimePrincipalIntrospection{
		Active: value.Active, ExpiresAt: value.ExpiresAt.UTC(), TenantID: strings.TrimSpace(value.TenantID), UserID: strings.TrimSpace(value.UserID),
		RuntimeID: strings.TrimSpace(value.RuntimeID), ExecutionProfile: strings.TrimSpace(value.ExecutionProfile), NodeID: strings.TrimSpace(value.NodeID),
		ImageDigest: strings.TrimSpace(value.ImageDigest), Audience: strings.TrimSpace(value.Audience),
		FencingRevision:       strings.TrimSpace(value.FencingRevision),
		AuthorizationRevision: strings.TrimSpace(value.AuthorizationRevision), CapabilityGrants: value.CapabilityGrants,
		OrgID: strings.TrimSpace(value.OrgID), OrgScopeIDs: value.OrgScopeIDs, SupportOrgID: strings.TrimSpace(value.SupportOrgID),
		SupportOrgScopeIDs: value.SupportOrgScopeIDs, ReportingScopeUserIDs: value.ReportingScopeUserIDs,
		Assurance: strings.TrimSpace(value.Assurance), PublicKeyThumbprint: strings.TrimSpace(value.PublicKeyThumbprint),
	}
}

func normalizeRuntimeBootstrapRequest(value RuntimeBootstrapRequest) RuntimeBootstrapRequest {
	value.TenantID = strings.TrimSpace(value.TenantID)
	value.UserID = strings.TrimSpace(value.UserID)
	value.RuntimeID = strings.TrimSpace(value.RuntimeID)
	value.ExecutionProfile = strings.TrimSpace(value.ExecutionProfile)
	value.NodeID = strings.TrimSpace(value.NodeID)
	value.ImageDigest = strings.ToLower(strings.TrimSpace(value.ImageDigest))
	value.FencingToken = strings.TrimSpace(value.FencingToken)
	value.Audience = strings.TrimSpace(value.Audience)
	value.Capabilities = append([]string(nil), value.Capabilities...)
	for index := range value.Capabilities {
		value.Capabilities[index] = strings.TrimSpace(value.Capabilities[index])
	}
	slices.Sort(value.Capabilities)
	value.Capabilities = slices.Compact(value.Capabilities)
	return value
}

func validRuntimeBootstrapRequest(value RuntimeBootstrapRequest) bool {
	if !identifierPattern.MatchString(value.TenantID) || !identifierPattern.MatchString(value.UserID) || !identifierPattern.MatchString(value.RuntimeID) ||
		!identifierPattern.MatchString(value.ExecutionProfile) || !validOptionalNodeID(value.NodeID) || !identifierPattern.MatchString(value.Audience) ||
		!imageDigestPattern.MatchString(value.ImageDigest) || len(value.FencingToken) < 16 || len(value.FencingToken) > 256 || strings.ContainsAny(value.FencingToken, "\x00\r\n") ||
		value.TTL < time.Second || value.TTL > maximumBootstrapTTL || value.TTL%time.Second != 0 || len(value.Capabilities) == 0 || len(value.Capabilities) > 32 {
		return false
	}
	for _, capability := range value.Capabilities {
		if !capabilitySegmentPattern.MatchString(capability) {
			return false
		}
	}
	return true
}

func validRuntimePrincipalIntrospection(value RuntimePrincipalIntrospection) bool {
	if !identifierPattern.MatchString(value.TenantID) || !identifierPattern.MatchString(value.UserID) || !identifierPattern.MatchString(value.RuntimeID) ||
		!identifierPattern.MatchString(value.ExecutionProfile) || !validOptionalNodeID(value.NodeID) || !identifierPattern.MatchString(value.Audience) ||
		!imageDigestPattern.MatchString(value.ImageDigest) || !authorizationValuePattern.MatchString(value.FencingRevision) || !authorizationValuePattern.MatchString(value.AuthorizationRevision) ||
		!authorizationValuePattern.MatchString(value.Assurance) || value.PublicKeyThumbprint == "" || len(value.PublicKeyThumbprint) > 256 ||
		len(value.CapabilityGrants) == 0 || len(value.CapabilityGrants) > 32 {
		return false
	}
	for _, grant := range value.CapabilityGrants {
		if !capabilitySegmentPattern.MatchString(strings.TrimSpace(grant.Capability)) || len(grant.DataScopes) == 0 || len(grant.DataScopes) > 5 {
			return false
		}
	}
	return true
}

func validConnectionTicket(value ConnectionTicket) bool {
	return identifierPattern.MatchString(strings.TrimSpace(value.TenantID)) && identifierPattern.MatchString(strings.TrimSpace(value.UserID)) &&
		identifierPattern.MatchString(strings.TrimSpace(value.RuntimeID)) && identifierPattern.MatchString(strings.TrimSpace(value.ExecutionProfile)) &&
		identifierPattern.MatchString(strings.TrimSpace(value.NodeID)) && identifierPattern.MatchString(strings.TrimSpace(value.Audience)) &&
		identifierPattern.MatchString(strings.TrimSpace(value.RouteID)) && identifierPattern.MatchString(strings.TrimSpace(value.Purpose)) &&
		authorizationValuePattern.MatchString(strings.TrimSpace(value.AuthorizationRevision)) && validPublicKeyThumbprint(value.ProofKeyThumbprint)
}

func validOptionalNodeID(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || identifierPattern.MatchString(value)
}

func validPublicKeyThumbprint(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}
