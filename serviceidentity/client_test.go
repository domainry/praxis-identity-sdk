package serviceidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var clientTestNow = time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

func TestClientExchangesSignedProofCachesByExactTenantScopeAndRedactsToken(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	privateKeyFile := writeClientPrivateKey(t, privateKey, 0o600)
	var calls atomic.Int64
	transport := clientRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		if request.Method != http.MethodPost || request.URL.Path != exchangePath || request.URL.RawQuery != "" ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Accept") != "application/json" ||
			request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" || request.Header.Get("Origin") != "" {
			t.Errorf("request method=%s url=%s headers=%v", request.Method, request.URL.String(), request.Header)
			return clientJSONResponse(http.StatusBadRequest, map[string]string{"code": "invalid"}), nil
		}
		var input exchangeClientRequest
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			t.Errorf("decode request: %v", err)
			return clientJSONResponse(http.StatusBadRequest, map[string]string{"code": "invalid"}), nil
		}
		nonce, nonceErr := base64.RawURLEncoding.DecodeString(input.Nonce)
		signature, signatureErr := base64.RawURLEncoding.DecodeString(input.Signature)
		issuedAt := time.UnixMilli(input.IssuedAtMillis).UTC()
		payload := exchangeSigningPayload(
			input.TenantID, input.ApplicationKey, input.KeyID, input.Audience, input.Grants, issuedAt, nonce,
		)
		if nonceErr != nil || signatureErr != nil || len(nonce) != 32 ||
			!ed25519.Verify(privateKey.Public().(ed25519.PublicKey), payload, signature) ||
			input.ApplicationKey != "praxis-llm-gateway" || input.KeyID != "gateway-key-a" ||
			input.Audience != "praxis-secret" || len(input.Grants) != 1 ||
			input.Grants[0] != (Grant{Resource: "secret_value", Action: "use"}) {
			t.Errorf("invalid signed exchange input: %+v", input)
			return clientJSONResponse(http.StatusBadRequest, map[string]string{"code": "invalid"}), nil
		}
		return clientJSONResponse(http.StatusOK, exchangeClientResponse{
			AccessToken: "short-service-token-" + input.TenantID, TokenType: "Bearer",
			ExpiresAtMillis: input.IssuedAtMillis + int64(time.Minute/time.Millisecond),
			TenantID:        input.TenantID, ApplicationKey: input.ApplicationKey, Audience: input.Audience,
			AuthorizationRevision: "sar_revision-a", Grants: input.Grants, Assurance: WorkloadKeyAssurance,
		}), nil
	})
	client, err := NewClient(ClientConfig{
		Endpoint: "http://127.0.0.1:31941", ApplicationKey: "praxis-llm-gateway", KeyID: "gateway-key-a",
		PrivateKeyFile: privateKeyFile, Development: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.http = &http.Client{Transport: transport}
	client.now = func() time.Time { return clientTestNow }
	client.random = bytes.NewReader(bytes.Repeat([]byte{9}, 96))
	grant := Grant{Resource: "secret_value", Action: "use"}

	const goroutines = 12
	results := make(chan Token, goroutines)
	errorsChannel := make(chan error, goroutines)
	var group sync.WaitGroup
	for range goroutines {
		group.Add(1)
		go func() {
			defer group.Done()
			token, tokenErr := client.Token(t.Context(), "tenant-a", "praxis-secret", []Grant{grant})
			results <- token
			errorsChannel <- tokenErr
		}()
	}
	group.Wait()
	close(results)
	close(errorsChannel)
	for tokenErr := range errorsChannel {
		if tokenErr != nil {
			t.Fatal(tokenErr)
		}
	}
	for token := range results {
		if token.Bearer() != "short-service-token-tenant-a" ||
			token.AuthorizationRevision() != "sar_revision-a" ||
			!token.ExpiresAt().Equal(clientTestNow.Add(time.Minute)) || strings.Contains(fmt.Sprintf("%v %#v", token, token), token.Bearer()) {
			t.Fatalf("token contract failed: %v %#v", token, token)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("concurrent cache exchange calls=%d", calls.Load())
	}
	tenantB, err := client.Token(t.Context(), "tenant-b", "praxis-secret", []Grant{grant})
	if err != nil || tenantB.Bearer() != "short-service-token-tenant-b" || calls.Load() != 2 {
		t.Fatalf("tenant-b token=%v calls=%d err=%v", tenantB, calls.Load(), err)
	}
	formatted := fmt.Sprintf("%v %#v", client, client)
	if strings.Contains(formatted, privateKeyFile) || strings.Contains(formatted, tenantB.Bearer()) {
		t.Fatalf("client formatting leaked secret material: %s", formatted)
	}
}

func TestClientRejectsMismatchedOrReflectiveExchangeResponse(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	privateKeyFile := writeClientPrivateKey(t, privateKey, 0o600)
	transport := clientRoundTripper(func(request *http.Request) (*http.Response, error) {
		var input exchangeClientRequest
		_ = json.NewDecoder(request.Body).Decode(&input)
		return clientJSONResponse(http.StatusOK, map[string]any{
			"access_token": "attacker-token-must-not-leak", "token_type": "Bearer",
			"expires_at_ms": input.IssuedAtMillis + 60_000, "tenant_id": "tenant-b",
			"application_key": input.ApplicationKey, "audience": input.Audience,
			"authorization_revision": "revision-a", "grants": input.Grants,
			"assurance": WorkloadKeyAssurance, "unexpected": "field",
		}), nil
	})
	client, err := NewClient(ClientConfig{
		Endpoint: "http://127.0.0.1:31941", ApplicationKey: "praxis-llm-gateway", KeyID: "gateway-key-a",
		PrivateKeyFile: privateKeyFile, Development: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.http = &http.Client{Transport: transport}
	client.now = func() time.Time { return clientTestNow }
	client.random = bytes.NewReader(bytes.Repeat([]byte{1}, 32))
	_, err = client.Token(t.Context(), "tenant-a", "praxis-secret", []Grant{{Resource: "secret_value", Action: "use"}})
	if !errors.Is(err, ErrExchange) || strings.Contains(err.Error(), "attacker-token") || strings.Contains(err.Error(), "tenant-b") {
		t.Fatalf("unsafe error: %v", err)
	}
}

func TestClientRejectsUnsafeEndpointAndPrivateKeyFiles(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	safe := writeClientPrivateKey(t, privateKey, 0o600)
	base := ClientConfig{
		Endpoint: "https://identity.example.test", ApplicationKey: "praxis-llm-gateway",
		KeyID: "gateway-key-a", PrivateKeyFile: safe,
	}
	for name, mutate := range map[string]func(*ClientConfig){
		"production http": func(value *ClientConfig) { value.Endpoint = "http://identity.example.test" },
		"endpoint credential": func(value *ClientConfig) {
			value.Endpoint = "https://user:password@identity.example.test"
		},
		"endpoint query":    func(value *ClientConfig) { value.Endpoint = "https://identity.example.test?target=other" },
		"loopback prod":     func(value *ClientConfig) { value.Endpoint = "https://127.0.0.1" },
		"invalid key id":    func(value *ClientConfig) { value.KeyID = "../key" },
		"empty application": func(value *ClientConfig) { value.ApplicationKey = "" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if _, err := NewClient(candidate); err == nil {
				t.Fatal("unsafe client configuration accepted")
			}
		})
	}
	development := base
	development.Endpoint = "http://identity:31810"
	development.Development = true
	development.DevelopmentHost = "identity"
	if _, err := NewClient(development); err != nil {
		t.Fatalf("explicit local Docker Identity host rejected: %v", err)
	}
	development.DevelopmentHost = "other-service"
	if _, err := NewClient(development); err == nil {
		t.Fatal("unapproved local Docker Identity host accepted")
	}
	development.Development = false
	development.DevelopmentHost = "identity"
	if _, err := NewClient(development); err == nil {
		t.Fatal("development Identity host accepted in production")
	}

	worldReadable := writeClientPrivateKey(t, privateKey, 0o644)
	candidate := base
	candidate.PrivateKeyFile = worldReadable
	if _, err := NewClient(candidate); err == nil {
		t.Fatal("world-readable private key accepted")
	}
	symlink := filepath.Join(t.TempDir(), "gateway-link.key")
	if err := os.Symlink(safe, symlink); err != nil {
		t.Fatal(err)
	}
	candidate.PrivateKeyFile = symlink
	if _, err := NewClient(candidate); err == nil {
		t.Fatal("symlinked private key accepted")
	}
	inconsistent := append(ed25519.PrivateKey(nil), privateKey...)
	inconsistent[len(inconsistent)-1] ^= 0xff
	inconsistentFile := writeClientPrivateKey(t, inconsistent, 0o600)
	candidate.PrivateKeyFile = inconsistentFile
	if _, err := NewClient(candidate); err == nil {
		t.Fatal("inconsistent Ed25519 keypair accepted")
	}
}

func TestClientRejectsCloudMetadataAndFabricAddresses(t *testing.T) {
	for _, value := range []string{
		"168.63.129.16",
		"169.254.169.254",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::a9fe:a9fe",
		"fd00:ec2::254",
		"fd20:ce::254",
	} {
		if allowedClientAddress(netip.MustParseAddr(value), false, false) {
			t.Fatalf("cloud metadata or fabric address %s accepted", value)
		}
	}
}

func TestClientSigningPayloadMatchesCrossLanguageVector(t *testing.T) {
	payload := exchangeSigningPayload(
		"tenant-a", "praxis-control", "key-a", "praxis-identity",
		[]Grant{{Resource: "runtime_identity_bootstrap", Action: "create"}},
		time.UnixMilli(1_700_000_000_123).UTC(), []byte("0123456789abcdef"),
	)
	expected := "praxis-service-principal-exchange-v1\ntenant-a\npraxis-control\nkey-a\npraxis-identity\n1700000000123\n" +
		"MDEyMzQ1Njc4OWFiY2RlZg\ngrant:cnVudGltZV9pZGVudGl0eV9ib290c3RyYXA:Y3JlYXRl"
	if string(payload) != expected {
		t.Fatalf("payload=%q", payload)
	}
}

func writeClientPrivateKey(t *testing.T, key ed25519.PrivateKey, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "service-workload.key")
	encoded := base64.RawURLEncoding.EncodeToString(key)
	if err := os.WriteFile(path, []byte(encoded), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

type clientRoundTripper func(*http.Request) (*http.Response, error)

func (roundTripper clientRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTripper(request)
}

func clientJSONResponse(status int, value any) *http.Response {
	body, _ := json.Marshal(value)
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}
