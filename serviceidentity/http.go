package serviceidentity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type EndpointPolicy struct {
	Audience string
	Grant    Grant
}

type principalContextKey struct{}

func (verifier *Verifier) Require(policy EndpointPolicy, next http.Handler) (http.Handler, error) {
	policy.Audience = strings.TrimSpace(policy.Audience)
	policy.Grant = policy.Grant.normalize()
	if verifier == nil || !identifierPattern.MatchString(policy.Audience) || policy.Grant.validate() != nil || next == nil {
		return nil, errors.New("service principal endpoint policy is invalid")
	}
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		setSecurityHeaders(response.Header())
		values := request.Header.Values("Authorization")
		if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
			writeUnauthorized(response)
			return
		}
		token := strings.TrimPrefix(values[0], "Bearer ")
		if token == "" || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
			writeUnauthorized(response)
			return
		}
		principal, err := verifier.Verify(token, policy.Audience, policy.Grant, time.Now().UTC())
		if err != nil {
			writeUnauthorized(response)
			return
		}
		context := context.WithValue(request.Context(), principalContextKey{}, principal)
		next.ServeHTTP(response, request.WithContext(context))
	}), nil
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

func setSecurityHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}

func writeUnauthorized(response http.ResponseWriter) {
	response.Header().Set("WWW-Authenticate", "Bearer")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(response).Encode(map[string]string{"error": "service_principal_invalid"})
}
