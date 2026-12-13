package serviceidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRuntimeIdentityClientBindsConnectionTicketToProofKey(t *testing.T) {
	thumbprint := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	client := runtimeIdentityTestClient(t, func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case exchangePath:
			return runtimeIdentityExchangeResponse(request, "connection_ticket", "create")
		case connectionTicketPath:
			var input struct {
				ProofKeyThumbprint string `json:"proof_key_thumbprint"`
			}
			if json.NewDecoder(request.Body).Decode(&input) != nil || input.ProofKeyThumbprint != thumbprint {
				t.Fatal("connection ticket request did not preserve the Holder key thumbprint")
			}
			return clientJSONResponse(http.StatusCreated, map[string]any{
				"access_token": "connection-ticket", "token_type": "Bearer", "expires_at": clientTestNow.Add(time.Minute),
				"tenant_id": "tenant-a", "user_id": "user-a", "runtime_id": "runtime-a", "execution_profile": "standard",
				"node_id": "node-a", "audience": "praxis-relay", "route_id": "route-a", "purpose": "relay_node_tunnel",
				"authorization_revision": "revision-a", "proof_key_thumbprint": thumbprint,
			}), nil
		default:
			return nil, errors.New("unexpected path")
		}
	})
	ticket, err := client.IssueConnectionTicket(t.Context(), ConnectionTicketRequest{
		TenantID: "tenant-a", RuntimeAccessToken: "runtime-token", RuntimeAudience: "praxis-runtime",
		Audience: "praxis-relay", RouteID: "route-a", Purpose: "relay_node_tunnel",
		ProofKeyThumbprint: thumbprint, TTL: time.Minute,
	})
	if err != nil || ticket.ProofKeyThumbprint != thumbprint {
		t.Fatalf("ticket=%v err=%v", ticket, err)
	}
}

func TestRuntimeIdentityClientUsesExactGrantAndRedactsCredentials(t *testing.T) {
	client := runtimeIdentityTestClient(t, func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case exchangePath:
			return runtimeIdentityExchangeResponse(request, "runtime_identity_bootstrap", "create")
		case runtimeBootstrapPath:
			if request.Header.Get("Authorization") != "Bearer service-token" {
				t.Fatal("runtime bootstrap request did not use service principal")
			}
			return clientJSONResponse(http.StatusCreated, map[string]any{
				"bootstrap_id": "bootstrap-a", "bootstrap_secret": "bootstrap-secret",
				"expires_at": clientTestNow.Add(time.Minute),
			}), nil
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
			return nil, errors.New("unexpected path")
		}
	})
	credential, err := client.IssueRuntimeBootstrap(t.Context(), RuntimeBootstrapRequest{
		TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", ExecutionProfile: "standard",
		NodeID: "node-a", ImageDigest: "sha256:" + strings.Repeat("a", 64), FencingToken: "fencing-token-0001",
		Audience: "praxis-runtime", Capabilities: []string{"code.runtime.execute"}, TTL: time.Minute,
	})
	if err != nil || credential.BootstrapID != "bootstrap-a" || credential.BootstrapSecret != "bootstrap-secret" ||
		credential.IdentityEndpoint != "http://127.0.0.1:31941/praxis/public/runtime-principals/exchange" {
		t.Fatalf("credential=%v err=%v", credential, err)
	}
	if formatted := fmt.Sprintf("%v %#v", credential, credential); strings.Contains(formatted, "bootstrap-secret") {
		t.Fatalf("credential formatter leaked secret: %s", formatted)
	}
}

func TestRuntimeIdentityClientRevokesExactRuntimeGeneration(t *testing.T) {
	client := runtimeIdentityTestClient(t, func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case exchangePath:
			return runtimeIdentityExchangeResponse(request, "runtime_identity_principal", "revoke")
		case runtimeRevocationPath:
			var input struct {
				TenantID     string `json:"tenant_id"`
				RuntimeID    string `json:"runtime_id"`
				FencingToken string `json:"fencing_token"`
			}
			if request.Header.Get("Authorization") != "Bearer service-token" || json.NewDecoder(request.Body).Decode(&input) != nil ||
				input.TenantID != "tenant-a" || input.RuntimeID != "runtime-a" || input.FencingToken != "fencing-token-0001" {
				t.Fatal("runtime revocation did not bind the exact generation")
			}
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, ContentLength: 0}, nil
		default:
			return nil, errors.New("unexpected path")
		}
	})
	revocation := RuntimePrincipalRevocation{
		TenantID: "tenant-a", RuntimeID: "runtime-a", FencingToken: "fencing-token-0001",
	}
	if formatted := fmt.Sprintf("%v %#v", revocation, revocation); strings.Contains(formatted, revocation.FencingToken) {
		t.Fatalf("runtime revocation formatter leaked the fencing token")
	}
	err := client.RevokeRuntimePrincipal(t.Context(), revocation)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeIdentityClientRejectsAmbiguousRevocationBeforeNetwork(t *testing.T) {
	client := runtimeIdentityTestClient(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid runtime revocation reached the network")
		return nil, errors.New("unexpected request")
	})
	for _, input := range []RuntimePrincipalRevocation{
		{TenantID: "tenant-a", RuntimeID: "runtime-a", FencingToken: "short"},
		{TenantID: "tenant-a", RuntimeID: "runtime-a", FencingToken: "fencing-token-0001\n"},
		{TenantID: "tenant-a", RuntimeID: "runtime attacker", FencingToken: "fencing-token-0001"},
	} {
		if err := client.RevokeRuntimePrincipal(t.Context(), input); !errors.Is(err, ErrRuntimeIdentity) {
			t.Fatalf("invalid runtime revocation accepted: %v", err)
		}
	}
}

func TestRuntimeIdentityClientAllowsNodeIndependentBootstrap(t *testing.T) {
	client := runtimeIdentityTestClient(t, func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case exchangePath:
			return runtimeIdentityExchangeResponse(request, "runtime_identity_bootstrap", "create")
		case runtimeBootstrapPath:
			var payload struct {
				NodeID string `json:"node_id"`
			}
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil || payload.NodeID != "" {
				t.Fatalf("unexpected Kubernetes bootstrap payload: %+v err=%v", payload, err)
			}
			return clientJSONResponse(http.StatusCreated, map[string]any{
				"bootstrap_id": "bootstrap-kubernetes", "bootstrap_secret": "bootstrap-secret",
				"expires_at": clientTestNow.Add(time.Minute),
			}), nil
		default:
			return nil, errors.New("unexpected path")
		}
	})
	_, err := client.IssueRuntimeBootstrap(t.Context(), RuntimeBootstrapRequest{
		TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", ExecutionProfile: "standard",
		ImageDigest: "sha256:" + strings.Repeat("a", 64), FencingToken: "fencing-token-0001",
		Audience: "praxis-runtime", Capabilities: []string{"code.runtime.execute"}, TTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("node-independent bootstrap rejected: %v", err)
	}
}

func TestRuntimeIdentityClientRejectsUnknownPrincipalResponse(t *testing.T) {
	client := runtimeIdentityTestClient(t, func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case exchangePath:
			return runtimeIdentityExchangeResponse(request, "runtime_identity_principal", "introspect")
		case runtimeIntrospectionPath:
			return clientJSONResponse(http.StatusOK, map[string]any{"active": false, "access_token": "must-not-leak"}), nil
		default:
			return nil, errors.New("unexpected path")
		}
	})
	_, err := client.IntrospectRuntimePrincipal(t.Context(), "tenant-a", "runtime-token", "praxis-runtime")
	if !errors.Is(err, ErrRuntimeIdentity) || strings.Contains(err.Error(), "must-not-leak") || strings.Contains(err.Error(), "runtime-token") {
		t.Fatalf("unsafe introspection error: %v", err)
	}
}

func runtimeIdentityTestClient(t *testing.T, transport clientRoundTripper) *Client {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	client, err := NewClient(ClientConfig{
		Endpoint: "http://127.0.0.1:31941", ApplicationKey: "praxis-control", KeyID: "control-key-a",
		PrivateKeyFile: writeClientPrivateKey(t, privateKey, 0o600), Development: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.http = &http.Client{Transport: transport}
	client.now = func() time.Time { return clientTestNow }
	client.random = bytes.NewReader(bytes.Repeat([]byte{9}, 256))
	return client
}

func runtimeIdentityExchangeResponse(request *http.Request, resource, action string) (*http.Response, error) {
	var input exchangeClientRequest
	if json.NewDecoder(request.Body).Decode(&input) != nil || input.Audience != runtimeIdentityAudience || len(input.Grants) != 1 ||
		input.Grants[0] != (Grant{Resource: resource, Action: action}) {
		return clientJSONResponse(http.StatusForbidden, map[string]string{"error": "forbidden"}), nil
	}
	return clientJSONResponse(http.StatusOK, exchangeClientResponse{
		AccessToken: "service-token", TokenType: "Bearer", ExpiresAtMillis: input.IssuedAtMillis + 60_000,
		TenantID: input.TenantID, ApplicationKey: input.ApplicationKey, Audience: input.Audience,
		AuthorizationRevision: "revision-a", Grants: input.Grants, Assurance: WorkloadKeyAssurance,
	}), nil
}
