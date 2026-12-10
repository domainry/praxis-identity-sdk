package runtimeidentity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type EndpointPolicy struct {
	Audience     string
	Capability   string
	PublicOrigin string
}

type principalContextKey struct{}

func (verifier *Verifier) Require(policy EndpointPolicy, next http.Handler) (http.Handler, error) {
	policy.Audience = strings.TrimSpace(policy.Audience)
	policy.Capability = strings.TrimSpace(policy.Capability)
	var developmentHTTPHosts map[string]struct{}
	if verifier != nil {
		developmentHTTPHosts = verifier.developmentHTTPHosts
	}
	publicOrigin, err := canonicalPublicOrigin(policy.PublicOrigin, developmentHTTPHosts)
	if verifier == nil || !identifierPattern.MatchString(policy.Audience) || !capabilityPattern.MatchString(policy.Capability) ||
		err != nil || next == nil {
		return nil, errors.New("runtime principal endpoint policy is invalid")
	}
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		setSecurityHeaders(response.Header())
		accessToken, valid := dpopAccessToken(request.Header.Values("Authorization"))
		proofValues := request.Header.Values("DPoP")
		if !valid || len(proofValues) != 1 || invalidCompactToken(proofValues[0]) {
			writeUnauthorized(response)
			return
		}
		path := request.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		targetURI := publicOrigin + path
		principal, err := verifier.VerifyRequest(
			request.Context(), accessToken, proofValues[0], request.Method, targetURI,
			policy.Audience, policy.Capability, time.Now().UTC(),
		)
		if err != nil {
			writeUnauthorized(response)
			return
		}
		ctx := context.WithValue(request.Context(), principalContextKey{}, principal)
		next.ServeHTTP(response, request.WithContext(ctx))
	}), nil
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

func canonicalPublicOrigin(value string, developmentHTTPHosts map[string]struct{}) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || value != strings.TrimSpace(value) || parsed.Path != "" && parsed.Path != "/" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", ErrForbidden
	}
	canonical, err := canonicalTargetURI(strings.TrimRight(value, "/")+"/", developmentHTTPHosts)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(canonical, "/"), nil
}

func dpopAccessToken(values []string) (string, bool) {
	if len(values) != 1 || values[0] == "" || strings.ContainsAny(values[0], "\t\r\n") {
		return "", false
	}
	separator := strings.IndexByte(values[0], ' ')
	if separator < 1 || !strings.EqualFold(values[0][:separator], "DPoP") {
		return "", false
	}
	token := strings.TrimLeft(values[0][separator:], " ")
	if invalidCompactToken(token) {
		return "", false
	}
	return token, true
}

func invalidCompactToken(value string) bool {
	return value == "" || value != strings.TrimSpace(value) || len(value) > maxTokenBytes || strings.ContainsAny(value, " \t\r\n")
}

func setSecurityHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}

func writeUnauthorized(response http.ResponseWriter) {
	response.Header().Set("WWW-Authenticate", "DPoP error=\"invalid_dpop_proof\"")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(response).Encode(map[string]string{"error": "runtime_principal_invalid"})
}
