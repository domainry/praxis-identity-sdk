package serviceidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	"github.com/domainry/praxis-identity-sdk/internal/strictjson"
)

const (
	permissionCatalogAudience           = "praxis-identity"
	permissionCatalogSourceSnapshotPath = "/praxis/service/permission-catalog/v1/source-snapshot"
	permissionCatalogReconcilePath      = "/praxis/service/permission-catalog/v1/reconcile"
	maximumPermissionCatalogBytes       = 512 << 10
)

var (
	ErrPermissionCatalog         = errors.New("permission catalog operation failed")
	ErrPermissionCatalogConflict = errors.New("permission catalog revision conflict")
	permissionCatalogReadGrant   = Grant{Resource: "permission_catalog", Action: "read"}
	permissionCatalogWriteGrant  = Grant{Resource: "permission_catalog", Action: "reconcile"}
)

func (client *Client) PermissionSourceSnapshot(
	ctx context.Context,
	tenantID string,
	sourceOwner string,
) (identitysdk.PermissionSourceSnapshot, error) {
	input := identitysdk.PermissionSourceSnapshotRequest{SourceOwner: strings.TrimSpace(sourceOwner)}
	if client == nil || ctx == nil || input.ValidateContract() != nil || input.SourceOwner != "service:"+client.applicationKey {
		return identitysdk.PermissionSourceSnapshot{}, ErrPermissionCatalog
	}
	var output identitysdk.PermissionSourceSnapshot
	if err := client.permissionCatalogRequest(
		ctx, strings.TrimSpace(tenantID), http.MethodPost, permissionCatalogSourceSnapshotPath,
		permissionCatalogReadGrant, input, &output,
	); err != nil {
		return identitysdk.PermissionSourceSnapshot{}, err
	}
	if output.ValidateFor(input) != nil {
		return identitysdk.PermissionSourceSnapshot{}, ErrPermissionCatalog
	}
	return output, nil
}

func (client *Client) ReconcilePermissionCatalog(
	ctx context.Context,
	tenantID string,
	input identitysdk.PermissionReconcileRequest,
) (identitysdk.PermissionReconcileReceipt, error) {
	if client == nil || ctx == nil || input.ValidateContract() != nil ||
		input.SourceOwner != "service:"+client.applicationKey {
		return identitysdk.PermissionReconcileReceipt{}, ErrPermissionCatalog
	}
	var output identitysdk.PermissionReconcileReceipt
	if err := client.permissionCatalogRequest(
		ctx, strings.TrimSpace(tenantID), http.MethodPut, permissionCatalogReconcilePath,
		permissionCatalogWriteGrant, input, &output,
	); err != nil {
		return identitysdk.PermissionReconcileReceipt{}, err
	}
	if output.ValidateFor(input) != nil {
		return identitysdk.PermissionReconcileReceipt{}, ErrPermissionCatalog
	}
	return output, nil
}

func (client *Client) permissionCatalogRequest(
	ctx context.Context,
	tenantID string,
	method string,
	path string,
	grant Grant,
	input any,
	output any,
) error {
	if client == nil || client.endpoint == nil || client.http == nil || ctx == nil || output == nil {
		return ErrPermissionCatalog
	}
	token, err := client.Token(ctx, tenantID, permissionCatalogAudience, []Grant{grant})
	if err != nil {
		return ErrPermissionCatalog
	}
	body, err := json.Marshal(input)
	if err != nil || len(body) == 0 || len(body) > maximumPermissionCatalogBytes {
		return ErrPermissionCatalog
	}
	request, err := http.NewRequestWithContext(ctx, method, client.endpoint.String()+path, bytes.NewReader(body))
	if err != nil {
		return ErrPermissionCatalog
	}
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return ErrPermissionCatalog
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		_, _ = io.CopyN(io.Discard, response.Body, 4096)
		return ErrPermissionCatalogConflict
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" ||
		!exactPermissionCatalogJSON(response.Header.Get("Content-Type")) || response.ContentLength > maximumPermissionCatalogBytes {
		_, _ = io.CopyN(io.Discard, response.Body, 4096)
		return ErrPermissionCatalog
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumPermissionCatalogBytes+1))
	if err != nil || len(content) == 0 || len(content) > maximumPermissionCatalogBytes || strictjson.Decode(content, output) != nil {
		return ErrPermissionCatalog
	}
	return nil
}

func exactPermissionCatalogJSON(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(strings.TrimSpace(value))
	return err == nil && mediaType == "application/json" && len(parameters) == 0
}
