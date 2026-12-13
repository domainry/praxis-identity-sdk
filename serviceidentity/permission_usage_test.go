package serviceidentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/action"
	identitysdk "github.com/domainry/domainry-identity-sdk"
)

func TestPermissionUsageRequiresCatalogWorkloadAndExactOwner(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier("https://identity.example.test/runtime", map[string]ed25519.PublicKey{"key-test": public})
	if err != nil {
		t.Fatal(err)
	}
	registry := action.NewRegistry()
	definition := identitysdk.PermissionDefinition{
		PermissionKey: "example.resources.read", ModuleKey: "example", GroupKey: "resources", ResourceKey: "example.resources",
		OperationKey: "read", Label: "Read resources", Category: "Resources", SourceKind: "module_http", GrantMode: "direct", ScopeKind: "none", DefaultLocale: "en",
		I18n: identitysdk.PermissionLocalizedText{"en": {ModuleLabel: "Example", GroupLabel: "Resources", ResourceLabel: "Resources", OperationLabel: "Read", Label: "Read resources"}},
	}
	if err := registry.Register(PermissionAction("service:praxis-control", definition, http.MethodGet, "/api/control-management/v1/runtimes", false)); err != nil {
		t.Fatal(err)
	}
	if err := registry.Freeze(); err != nil {
		t.Fatal(err)
	}
	handler, err := NewPermissionUsageHandler(verifier, registry, "praxis-control", "tenant-catalog")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, owner, tenant, application, audience, origin string
		grants                                             []Grant
		status                                             int
	}{
		{name: "authorized", owner: "service:praxis-control", tenant: "tenant-catalog", application: "praxis-identity", audience: "praxis-control", grants: []Grant{permissionUsageGrant()}, status: 200},
		{name: "other owner", owner: "service:praxis-monitoring", tenant: "tenant-catalog", application: "praxis-identity", audience: "praxis-control", grants: []Grant{permissionUsageGrant()}, status: 400},
		{name: "browser", owner: "service:praxis-control", tenant: "tenant-catalog", application: "praxis-identity", audience: "praxis-control", origin: "https://console.example.test", grants: []Grant{permissionUsageGrant()}, status: 400},
		{name: "other tenant", owner: "service:praxis-control", tenant: "tenant-other", application: "praxis-identity", audience: "praxis-control", grants: []Grant{permissionUsageGrant()}, status: 403},
		{name: "other application", owner: "service:praxis-control", tenant: "tenant-catalog", application: "praxis-monitoring", audience: "praxis-control", grants: []Grant{permissionUsageGrant()}, status: 403},
		{name: "extra grant", owner: "service:praxis-control", tenant: "tenant-catalog", application: "praxis-identity", audience: "praxis-control", grants: []Grant{permissionUsageGrant(), {Resource: "resource_delegation", Action: "introspect"}}, status: 403},
		{name: "other audience", owner: "service:praxis-control", tenant: "tenant-catalog", application: "praxis-identity", audience: "praxis-monitoring", grants: []Grant{permissionUsageGrant()}, status: 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, err := action.NewPermissionUsageRequest([]action.PermissionUsageQuery{{SourceOwner: test.owner, PermissionKeys: []string{definition.PermissionKey}}})
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(query)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, PermissionUsagePath, bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", test.origin)
			token := signTestToken(t, private, "key-test", time.Now().UTC(), func(fields map[string]any) {
				fields["iss"] = "https://identity.example.test/runtime"
				fields["aud"] = test.audience
				fields["tenant_id"] = test.tenant
				fields["sub"] = "service:" + test.application
				fields["application_key"] = test.application
				fields["grants"] = test.grants
			})
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status %d, want %d", response.Code, test.status)
			}
			if test.status == 200 {
				var snapshot action.PermissionUsageSnapshot
				if json.Unmarshal(response.Body.Bytes(), &snapshot) != nil || snapshot.ValidateFor(query) != nil || len(snapshot.Owners[0].Usages) != 1 {
					t.Fatal("registry did not return the exact authorized usage")
				}
			}
		})
	}
}
