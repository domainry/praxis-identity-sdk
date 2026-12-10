package serviceidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifierAcceptsExactServicePrincipalAndRejectsBypassVariants(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID := testKeyID(publicKey)
	verifier, err := NewVerifier("https://identity.example.com/runtime", map[string]ed25519.PublicKey{keyID: publicKey})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	required := Grant{Resource: "secret_value", Action: "use"}
	token := signTestToken(t, privateKey, keyID, now, func(payload map[string]any) {})
	principal, err := verifier.Verify(token, "praxis-secret", required, now.Add(time.Minute))
	if err != nil || principal.TenantID != "tenant-a" || principal.ApplicationKey != "praxis-llm-gateway" || !principal.Allows(required) {
		t.Fatalf("principal=%+v err=%v", principal, err)
	}

	cases := map[string]func(map[string]any){
		"audience": func(payload map[string]any) { payload["aud"] = "praxis-usage" },
		"type":     func(payload map[string]any) { payload["principal_type"] = "runtime" },
		"subject":  func(payload map[string]any) { payload["sub"] = "service:other" },
		"grant": func(payload map[string]any) {
			payload["grants"] = []map[string]string{{"resource": "secret_metadata", "action": "read"}}
		},
		"expired": func(payload map[string]any) { payload["exp"] = now.Add(-time.Second).Unix() },
		"too_long": func(payload map[string]any) {
			payload["exp"] = now.Add(maxTokenTTL + time.Second).Unix()
		},
		"unknown": func(payload map[string]any) { payload["unexpected"] = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := signTestToken(t, privateKey, keyID, now, mutate)
			if _, err := verifier.Verify(candidate, "praxis-secret", required, now.Add(time.Minute)); err == nil {
				t.Fatal("bypass token accepted")
			}
		})
	}
	parts := strings.Split(token, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 0x01
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(signature)
	if _, err := verifier.Verify(tampered, "praxis-secret", required, now.Add(time.Minute)); err == nil {
		t.Fatal("tampered token accepted")
	}
	if _, err := verifier.Verify(" "+token, "praxis-secret", required, now.Add(time.Minute)); err == nil {
		t.Fatal("whitespace-wrapped token accepted")
	}
	headerCases := map[string]func(map[string]any){
		"algorithm": func(header map[string]any) { header["alg"] = "HS256" },
		"type":      func(header map[string]any) { header["typ"] = "JWT" },
		"key":       func(header map[string]any) { header["kid"] = "unknown-key" },
		"critical":  func(header map[string]any) { header["crit"] = []string{"b64"} },
		"unknown":   func(header map[string]any) { header["unexpected"] = true },
	}
	for name, mutate := range headerCases {
		t.Run("header_"+name, func(t *testing.T) {
			candidate := signTestTokenWithHeader(t, privateKey, keyID, now, mutate, func(payload map[string]any) {})
			if _, err := verifier.Verify(candidate, "praxis-secret", required, now.Add(time.Minute)); err == nil {
				t.Fatal("header bypass token accepted")
			}
		})
	}
}

func TestTrustBundleReloadAndFileSafety(t *testing.T) {
	firstPublic, firstPrivate, _ := ed25519.GenerateKey(nil)
	secondPublic, secondPrivate, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	path := filepath.Join(directory, "identity-jwks.json")
	writeTestBundle(t, path, firstPublic)
	verifier, err := LoadVerifier("https://identity.example.com/runtime", path)
	if err != nil {
		t.Fatal(err)
	}
	grant := Grant{Resource: "secret_value", Action: "use"}
	firstToken := signTestToken(t, firstPrivate, testKeyID(firstPublic), now, func(payload map[string]any) {})
	if _, err := verifier.Verify(firstToken, "praxis-secret", grant, now); err != nil {
		t.Fatal(err)
	}
	writeTestBundle(t, path, secondPublic)
	if err := verifier.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(firstToken, "praxis-secret", grant, now); err == nil {
		t.Fatal("removed signing key remained trusted")
	}
	secondToken := signTestToken(t, secondPrivate, testKeyID(secondPublic), now, func(payload map[string]any) {})
	if _, err := verifier.Verify(secondToken, "praxis-secret", grant, now); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Reload(); err == nil {
		t.Fatal("invalid trust bundle reload succeeded")
	}
	if _, err := verifier.Verify(secondToken, "praxis-secret", grant, now); err != nil {
		t.Fatalf("failed reload discarded the last trusted key set: %v", err)
	}

	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVerifier("https://identity.example.com/runtime", path); err == nil {
		t.Fatal("group/world writable trust bundle accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "identity-jwks-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVerifier("https://identity.example.com/runtime", link); err == nil {
		t.Fatal("symbolic link trust bundle accepted")
	}
}

func TestHTTPMiddlewareRejectsLooseHeadersAndDoesNotLeakToken(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(nil)
	keyID := testKeyID(publicKey)
	verifier, _ := NewVerifier("https://identity.example.com/runtime", map[string]ed25519.PublicKey{keyID: publicKey})
	now := time.Now().UTC()
	token := signTestToken(t, privateKey, keyID, now, func(payload map[string]any) {})
	policy := EndpointPolicy{Audience: "praxis-secret", Grant: Grant{Resource: "secret_value", Action: "use"}}
	protected, err := verifier.Require(policy, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := PrincipalFromContext(request.Context())
		if !ok || principal.TenantID != "tenant-a" {
			t.Fatal("verified principal missing from context")
		}
		response.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}

	valid := httptest.NewRequest(http.MethodPost, "/internal/use", nil)
	valid.Header.Set("Authorization", "Bearer "+token)
	validResponse := httptest.NewRecorder()
	protected.ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusNoContent || validResponse.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("status=%d headers=%v", validResponse.Code, validResponse.Header())
	}

	for name, configure := range map[string]func(*http.Request){
		"missing":    func(request *http.Request) {},
		"wrong":      func(request *http.Request) { request.Header.Set("Authorization", token) },
		"whitespace": func(request *http.Request) { request.Header.Set("Authorization", "Bearer "+token+" ") },
		"duplicate": func(request *http.Request) {
			request.Header.Add("Authorization", "Bearer "+token)
			request.Header.Add("Authorization", "Bearer "+token)
		},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/internal/use", nil)
			configure(request)
			response := httptest.NewRecorder()
			protected.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), token) {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func signTestToken(t *testing.T, privateKey ed25519.PrivateKey, keyID string, now time.Time, mutate func(map[string]any)) string {
	return signTestTokenWithHeader(t, privateKey, keyID, now, func(header map[string]any) {}, mutate)
}

func signTestTokenWithHeader(
	t *testing.T,
	privateKey ed25519.PrivateKey,
	keyID string,
	now time.Time,
	mutateHeader func(map[string]any),
	mutatePayload func(map[string]any),
) string {
	t.Helper()
	header := map[string]any{"alg": "EdDSA", "kid": keyID, "typ": "praxis-service+jwt"}
	payload := map[string]any{
		"iss": "https://identity.example.com/runtime", "sub": "service:praxis-llm-gateway", "aud": "praxis-secret",
		"exp": now.Add(3 * time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(), "jti": "sat_example",
		"principal_type": "service", "tenant_id": "tenant-a", "application_key": "praxis-llm-gateway",
		"workload_key_id": "workload-key-a", "authorization_revision": "revision-a",
		"grants": []map[string]string{{"resource": "secret_value", "action": "use"}},
		"acr":    WorkloadKeyAssurance, "amr": []string{"workload_key"},
	}
	mutateHeader(header)
	mutatePayload(payload)
	headerJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(payload)
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := encodedHeader + "." + encodedPayload
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func writeTestBundle(t *testing.T, path string, publicKey ed25519.PublicKey) {
	t.Helper()
	content, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "use": "sig", "alg": "EdDSA", "kid": testKeyID(publicKey), "crv": "Ed25519",
		"x": base64.RawURLEncoding.EncodeToString(publicKey),
	}}})
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testKeyID(publicKey ed25519.PublicKey) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:8])
}
