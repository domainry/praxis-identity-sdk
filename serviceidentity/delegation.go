package serviceidentity

import (
	"context"
	"errors"
	"strings"
)

var delegationIntrospectionGrant = Grant{Resource: "resource_delegation", Action: "introspect"}

var ErrDelegationIntrospection = errors.New("delegation introspection failed")

// IntrospectDelegatedAccess checks the current Identity authorization for a
// delegation the caller has already verified locally.
func (client *Client) IntrospectDelegatedAccess(ctx context.Context, tenantID, workspaceID, purpose, accessToken string) error {
	if client == nil || ctx == nil || !identifierPattern.MatchString(tenantID) || !identifierPattern.MatchString(workspaceID) ||
		!identifierPattern.MatchString(purpose) || accessToken == "" || len(accessToken) > maxTokenBytes ||
		strings.ContainsAny(accessToken, "\t \r\n") {
		return ErrDelegationIntrospection
	}
	caller, err := client.Token(ctx, tenantID, runtimeIdentityAudience, []Grant{delegationIntrospectionGrant})
	if err != nil {
		return ErrDelegationIntrospection
	}
	input := struct {
		AccessToken string `json:"access_token"`
		WorkspaceID string `json:"workspace_id"`
		Purpose     string `json:"purpose"`
	}{AccessToken: accessToken, WorkspaceID: workspaceID, Purpose: purpose}
	if err := client.postRuntimeIdentityNoContent(ctx, caller, "/praxis/service/resource-delegations/introspect", input); err != nil {
		return ErrDelegationIntrospection
	}
	return nil
}
