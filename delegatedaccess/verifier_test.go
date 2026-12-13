package delegatedaccess

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type testActorClaims struct {
	Subject               string `json:"sub"`
	ApplicationKey        string `json:"application_key"`
	CredentialID          string `json:"credential_id"`
	AuthorizationRevision string `json:"authorization_revision"`
}

type testClaims struct {
	Issuer                string          `json:"iss"`
	Subject               string          `json:"sub"`
	Audience              string          `json:"aud"`
	ExpiresAt             int64           `json:"exp"`
	IssuedAt              int64           `json:"iat"`
	NotBefore             int64           `json:"nbf"`
	TokenID               string          `json:"jti"`
	PrincipalType         string          `json:"principal_type"`
	DelegationID          string          `json:"delegation_id"`
	DelegationRevision    string          `json:"delegation_revision"`
	TenantID              string          `json:"tenant_id"`
	UserID                string          `json:"user_id"`
	WorkspaceID           string          `json:"workspace_id"`
	Resource              string          `json:"resource"`
	Action                string          `json:"action"`
	Purpose               string          `json:"purpose"`
	AuthorizationRevision string          `json:"authorization_revision"`
	Actor                 testActorClaims `json:"act"`
	Assurance             string          `json:"acr"`
	Methods               []string        `json:"amr"`
}

func TestVerifierPreservesHumanSubjectAndServiceActor(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier("https://identity.example.com", map[string]ed25519.PublicKey{"key-a": publicKey})
	if err != nil {
		t.Fatal(err)
	}
	claims := validTestClaims(now)
	principal, err := verifier.Verify(signTestClaims(t, privateKey, claims, nil), validRequirement(), now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if principal.Subject != "user:user-a" || principal.UserID != "user-a" ||
		principal.Actor.Subject != "service:automation-a" || principal.Actor.ApplicationKey != "automation-a" ||
		principal.TenantID != "tenant-a" || principal.WorkspaceID != "workspace-a" ||
		principal.Resource != "runtime_workspace" || principal.Action != "operate" || principal.Purpose != "coding_session" {
		t.Fatalf("unexpected delegated principal: %s", principal)
	}
}

func TestVerifierRejectsScopeActorAndLifetimeConfusion(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier("https://identity.example.com", map[string]ed25519.PublicKey{"key-a": publicKey})
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*testClaims, *Requirement){
		"wrong audience":  func(_ *testClaims, requirement *Requirement) { requirement.Audience = "other-control" },
		"wrong workspace": func(_ *testClaims, requirement *Requirement) { requirement.WorkspaceID = "workspace-b" },
		"wrong resource":  func(_ *testClaims, requirement *Requirement) { requirement.Resource = "repository" },
		"wrong action":    func(_ *testClaims, requirement *Requirement) { requirement.Action = "delete" },
		"wrong purpose":   func(_ *testClaims, requirement *Requirement) { requirement.Purpose = "background_export" },
		"human mismatch": func(claims *testClaims, _ *Requirement) {
			claims.Subject = "user:user-b"
		},
		"actor mismatch": func(claims *testClaims, _ *Requirement) {
			claims.Actor.Subject = "service:automation-b"
		},
		"missing credential": func(claims *testClaims, _ *Requirement) {
			claims.Actor.CredentialID = ""
		},
		"excessive lifetime": func(claims *testClaims, _ *Requirement) {
			claims.ExpiresAt = now.Add(MaximumTokenTTL + time.Second).Unix()
		},
		"impersonation principal": func(claims *testClaims, _ *Requirement) {
			claims.PrincipalType = "human"
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			claims := validTestClaims(now)
			requirement := validRequirement()
			mutate(&claims, &requirement)
			if _, err := verifier.Verify(signTestClaims(t, privateKey, claims, nil), requirement, now.Add(10*time.Second)); err == nil {
				t.Fatal("unsafe delegated token was accepted")
			}
		})
	}
}

func TestVerifierRejectsUnknownClaimsTamperingAndExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier("https://identity.example.com", map[string]ed25519.PublicKey{"key-a": publicKey})
	if err != nil {
		t.Fatal(err)
	}
	claims := validTestClaims(now)
	unknown := signTestClaims(t, privateKey, claims, map[string]any{"provider_token": "must-not-be-accepted"})
	if _, err := verifier.Verify(unknown, validRequirement(), now.Add(time.Second)); err == nil {
		t.Fatal("token with unknown claim was accepted")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload = []byte(strings.Replace(string(payload), `"aud":"praxis-control"`, `"aud":"praxis-control","aud":"praxis-control"`, 1))
	if _, err := verifier.Verify(signTestPayload(t, privateKey, payload), validRequirement(), now.Add(time.Second)); err == nil {
		t.Fatal("token with duplicate claim was accepted")
	}
	valid := signTestClaims(t, privateKey, claims, nil)
	parts := strings.Split(valid, ".")
	parts[1] = parts[1][:len(parts[1])-1] + "A"
	if _, err := verifier.Verify(strings.Join(parts, "."), validRequirement(), now.Add(time.Second)); err == nil {
		t.Fatal("tampered token was accepted")
	}
	if _, err := verifier.Verify(valid, validRequirement(), time.Unix(claims.ExpiresAt, 0)); err == nil {
		t.Fatal("expired token was accepted")
	}
}

func TestPrincipalFormattingRedactsDelegatedIdentity(t *testing.T) {
	principal := Principal{TenantID: "tenant-secret", UserID: "user-secret", WorkspaceID: "workspace-secret"}
	formatted := fmt.Sprintf("%s|%v|%+v|%#v", principal, principal, principal, principal)
	for _, sensitive := range []string{"tenant-secret", "user-secret", "workspace-secret"} {
		if strings.Contains(formatted, sensitive) {
			t.Fatalf("formatted principal leaked %q: %s", sensitive, formatted)
		}
	}
}

func validRequirement() Requirement {
	return Requirement{Audience: "praxis-control", WorkspaceID: "workspace-a", Resource: "runtime_workspace", Action: "operate", Purpose: "coding_session"}
}

func validTestClaims(now time.Time) testClaims {
	return testClaims{
		Issuer: "https://identity.example.com", Subject: "user:user-a", Audience: "praxis-control",
		ExpiresAt: now.Add(60 * time.Second).Unix(), IssuedAt: now.Unix(), NotBefore: now.Unix(),
		TokenID: "dat-token-a", PrincipalType: PrincipalType, DelegationID: "delegation-a",
		DelegationRevision: "delegation-revision-a", TenantID: "tenant-a", UserID: "user-a",
		WorkspaceID: "workspace-a", Resource: "runtime_workspace", Action: "operate", Purpose: "coding_session",
		AuthorizationRevision: "user-revision-a",
		Actor: testActorClaims{Subject: "service:automation-a", ApplicationKey: "automation-a",
			CredentialID: "credential-a", AuthorizationRevision: "actor-revision-a"},
		Assurance: Assurance, Methods: []string{AuthenticationMethodApplicationService, AuthenticationMethodDelegation},
	}
}

func signTestClaims(t *testing.T, privateKey ed25519.PrivateKey, claims testClaims, extras map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	if len(extras) != 0 {
		var values map[string]any
		if err := json.Unmarshal(payload, &values); err != nil {
			t.Fatal(err)
		}
		for key, value := range extras {
			values[key] = value
		}
		payload, err = json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
	}
	return signTestPayload(t, privateKey, payload)
}

func signTestPayload(t *testing.T, privateKey ed25519.PrivateKey, payload []byte) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "key-a", "typ": TokenType})
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(input)))
}
