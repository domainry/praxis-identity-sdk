package serviceidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/action"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	"github.com/domainry/praxis-identity-sdk/internal/strictjson"
	"github.com/domainry/praxis-identity-sdk/securefile"
)

const PermissionUsagePath = "/internal/iam/v1/permission-usages"

const (
	maximumUsageRequestBytes  = 64 << 10
	maximumUsageResponseBytes = 512 << 10
)

var errPermissionUsage = errors.New("permission usage unavailable")

func permissionUsageGrant() Grant {
	return Grant{Resource: "permission_usage", Action: "read"}
}

// NewPermissionUsageHandler serves only the frozen registry of one source owner.
// The installation Identity caller can read route metadata with an exact workload grant.
func NewPermissionUsageHandler(
	verifier *Verifier, registry *action.Registry, audience, catalogTenant string,
) (http.Handler, error) {
	if registry == nil || !registry.Frozen() || !identifierPattern.MatchString(catalogTenant) {
		return nil, errPermissionUsage
	}
	owner := "service:" + audience
	return verifier.Require(EndpointPolicy{Audience: audience, Grant: permissionUsageGrant()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok || principal.ApplicationKey != "praxis-identity" || principal.TenantID != catalogTenant || len(principal.Grants) != 1 {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != PermissionUsagePath || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
			r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Tenant-ID") != "" ||
			r.Header.Get("X-Domainry-Tenant-ID") != "" || !exactPermissionCatalogJSON(r.Header.Get("Content-Type")) {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		var input action.PermissionUsageRequest
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maximumUsageRequestBytes))
		if err != nil || strictjson.Decode(body, &input) != nil || len(input.Queries) != 1 ||
			input.Queries[0].SourceOwner != owner || len(input.Queries[0].PermissionKeys) > 128 || input.Validate() != nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		snapshot, err := registry.QueryPermissionUsages(r.Context(), input)
		if err != nil || snapshot.ValidateFor(input) != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snapshot)
	}))
}

type PermissionUsageClientConfig struct {
	Endpoint        string
	Audience        string
	CatalogTenant   string
	CAFile          string
	Development     bool
	DevelopmentHost string
}

type PermissionUsageClient struct {
	endpoint      string
	audience      string
	catalogTenant string
	http          *http.Client
	tokens        *Client
}

func NewPermissionUsageClient(config PermissionUsageClientConfig, tokens *Client) (*PermissionUsageClient, error) {
	if tokens == nil || tokens.applicationKey != "praxis-identity" || !identifierPattern.MatchString(config.Audience) ||
		!identifierPattern.MatchString(config.CatalogTenant) {
		return nil, errPermissionUsage
	}
	host, err := normalizeDevelopmentHost(config.DevelopmentHost, config.Development)
	if err != nil {
		return nil, errPermissionUsage
	}
	endpoint, err := validateClientEndpoint(config.Endpoint, config.Development, host)
	if err != nil {
		return nil, errPermissionUsage
	}
	client, err := newClientHTTPClient(endpoint, config.Development, host)
	if err != nil {
		return nil, errPermissionUsage
	}
	if config.CAFile != "" {
		certs, err := securefile.Read(config.CAFile, securefile.Policy{Label: "permission usage CA", Maximum: 64 << 10})
		roots := x509.NewCertPool()
		if err != nil || endpoint.Scheme != "https" || !roots.AppendCertsFromPEM(certs) {
			return nil, errPermissionUsage
		}
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	}
	return &PermissionUsageClient{endpoint: endpoint.String(), audience: config.Audience, catalogTenant: config.CatalogTenant, http: client, tokens: tokens}, nil
}

func (client *PermissionUsageClient) QueryPermissionUsages(ctx context.Context, input action.PermissionUsageRequest) (action.PermissionUsageSnapshot, error) {
	var snapshot action.PermissionUsageSnapshot
	if client == nil || ctx == nil || input.Validate() != nil || len(input.Queries) != 1 ||
		input.Queries[0].SourceOwner != "service:"+client.audience || len(input.Queries[0].PermissionKeys) > 128 {
		return snapshot, errPermissionUsage
	}
	body, err := json.Marshal(input)
	if err != nil || len(body) > maximumUsageRequestBytes {
		return snapshot, errPermissionUsage
	}
	token, err := client.tokens.Token(ctx, client.catalogTenant, client.audience, []Grant{permissionUsageGrant()})
	if err != nil {
		return snapshot, errPermissionUsage
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint+PermissionUsagePath, bytes.NewReader(body))
	if err != nil {
		return snapshot, errPermissionUsage
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	response, err := client.http.Do(request)
	if err != nil {
		return snapshot, errPermissionUsage
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !exactPermissionCatalogJSON(response.Header.Get("Content-Type")) ||
		strings.TrimSpace(response.Header.Get("Content-Encoding")) != "" || response.ContentLength > maximumUsageResponseBytes {
		return snapshot, errPermissionUsage
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maximumUsageResponseBytes+1))
	if err != nil || len(data) > maximumUsageResponseBytes || strictjson.Decode(data, &snapshot) != nil || snapshot.ValidateFor(input) != nil {
		return action.PermissionUsageSnapshot{}, errPermissionUsage
	}
	return snapshot, nil
}

// PermissionAction publishes one canonical usage from a source permission and its
// checked endpoint. Permissions with multiple callers retain one representative usage.
func PermissionAction(owner string, definition identitysdk.PermissionDefinition, method, path string, write bool) action.ActionDefinition {
	i18n := make(action.PermissionLocalizedText, len(definition.I18n))
	for locale, label := range definition.I18n {
		i18n[locale] = action.PermissionText(label)
	}
	effect, risk, idempotency := action.EffectRead, action.RiskLow, "not_applicable"
	if write {
		effect, risk, idempotency = action.EffectWrite, action.RiskHigh, "caller_key_required"
	}
	return action.ActionDefinition{
		Key: definition.PermissionKey, Owner: owner, SourceKind: definition.SourceKind,
		CapabilityKey: definition.ResourceKey, CapabilityLabel: definition.Label,
		OperationKey: definition.OperationKey, OperationLabel: definition.Label, Label: definition.Label,
		Exposures:     []action.Exposure{action.ExposureManagement},
		Authorization: action.Authorization{Strategy: action.AuthorizationAuthenticated},
		HTTP:          &action.HTTPBinding{Method: method, RouteTemplate: path},
		Permission: &action.PermissionDefinition{
			Key: definition.PermissionKey, Owner: owner, ModuleKey: definition.ModuleKey, GroupKey: definition.GroupKey,
			ResourceKey: definition.ResourceKey, OperationKey: definition.OperationKey, Label: definition.Label,
			Description: definition.Description, Category: definition.Category, GrantMode: action.PermissionGrantMode(definition.GrantMode),
			ScopeKind: action.PermissionScopeKind(definition.ScopeKind), ObjectKey: definition.ObjectKey,
			DefaultLocale: definition.DefaultLocale, I18n: i18n, LifecycleStatus: action.LifecycleActive,
		},
		EffectClass: effect, RiskLevel: risk, IdempotencyDecision: idempotency, AuditClass: "management",
		LifecycleStatus: action.LifecycleActive,
	}
}
