package serviceidentity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
)

func TestPermissionCatalogClientUsesShortLivedExactGrantTokens(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	sourceOwner := "service:praxis-secret"
	reconcile, err := identitysdk.NewPermissionReconcileRequest(sourceOwner, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer signed-service-token" ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Accept") != "application/json" {
			t.Fatalf("headers=%v", request.Header)
		}
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case permissionCatalogSourceSnapshotPath:
			if request.Method != http.MethodPost {
				t.Fatalf("method=%s", request.Method)
			}
			_ = json.NewEncoder(response).Encode(identitysdk.PermissionSourceSnapshot{
				SourceOwner: sourceOwner, SnapshotHash: reconcile.SnapshotHash,
			})
		case permissionCatalogReconcilePath:
			if request.Method != http.MethodPut {
				t.Fatalf("method=%s", request.Method)
			}
			_ = json.NewEncoder(response).Encode(identitysdk.PermissionReconcileReceipt{
				SourceOwner: sourceOwner, SnapshotHash: reconcile.SnapshotHash, DefinitionCount: 0,
			})
		default:
			http.NotFound(response, request)
		}
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		endpoint: endpoint, applicationKey: "praxis-secret", http: server.Client(), now: func() time.Time { return now },
		cache: map[string]Token{},
	}
	for _, grant := range []Grant{permissionCatalogReadGrant, permissionCatalogWriteGrant} {
		client.cache[tokenCacheKey("tenant-a", permissionCatalogAudience, []Grant{grant})] = Token{
			accessToken: "signed-service-token", expiresAt: now.Add(time.Minute), authorizationRevision: "revision-a",
		}
	}
	snapshot, err := client.PermissionSourceSnapshot(t.Context(), "tenant-a", sourceOwner)
	if err != nil || snapshot.SnapshotHash != reconcile.SnapshotHash {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
	receipt, err := client.ReconcilePermissionCatalog(t.Context(), "tenant-a", reconcile)
	if err != nil || receipt.SnapshotHash != reconcile.SnapshotHash {
		t.Fatalf("receipt=%+v err=%v", receipt, err)
	}
}
