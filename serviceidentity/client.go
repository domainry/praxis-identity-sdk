package serviceidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/domainry/praxis-identity-sdk/securefile"
)

const (
	ExchangeContractVersion     = "praxis-service-principal-exchange-v1"
	exchangePath                = "/praxis/public/service-principals/exchange"
	serviceTokenRefreshMargin   = 15 * time.Second
	maximumExchangeResponseSize = 64 << 10
	maximumPrivateKeyFileSize   = 512
	maximumTokenCacheEntries    = 8192
)

var (
	ErrExchange     = errors.New("service identity exchange failed")
	carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")
	wellKnownNAT64  = netip.MustParsePrefix("64:ff9b::/96")
	localUseNAT64   = netip.MustParsePrefix("64:ff9b:1::/48")
	azureFabricIPv4 = netip.MustParseAddr("168.63.129.16")
	awsMetadataIPv6 = netip.MustParseAddr("fd00:ec2::254")
	gcpMetadataIPv6 = netip.MustParseAddr("fd20:ce::254")
)

type ClientConfig struct {
	Endpoint        string
	ApplicationKey  string
	KeyID           string
	PrivateKeyFile  string
	Development     bool
	DevelopmentHost string
}

type Client struct {
	endpoint       *url.URL
	applicationKey string
	keyID          string
	privateKeyFile string
	http           *http.Client
	now            func() time.Time
	random         io.Reader
	mutex          sync.Mutex
	cache          map[string]Token
}

type Token struct {
	accessToken           string
	expiresAt             time.Time
	authorizationRevision string
}

func (token Token) Bearer() string {
	return token.accessToken
}

func (token Token) ExpiresAt() time.Time {
	return token.expiresAt
}

func (token Token) AuthorizationRevision() string {
	return token.authorizationRevision
}

func (Token) String() string { return "[redacted]" }

func (Token) GoString() string { return "[redacted]" }

func NewClient(config ClientConfig) (*Client, error) {
	developmentHost, err := normalizeDevelopmentHost(config.DevelopmentHost, config.Development)
	if err != nil {
		return nil, err
	}
	endpoint, err := validateClientEndpoint(config.Endpoint, config.Development, developmentHost)
	if err != nil || !identifierPattern.MatchString(strings.TrimSpace(config.ApplicationKey)) ||
		!identifierPattern.MatchString(strings.TrimSpace(config.KeyID)) {
		return nil, errors.New("service identity client configuration is invalid")
	}
	privateKeyFile, err := filepath.Abs(strings.TrimSpace(config.PrivateKeyFile))
	if err != nil || strings.TrimSpace(config.PrivateKeyFile) == "" {
		return nil, errors.New("service identity private key path is invalid")
	}
	privateKey, err := readPrivateKey(privateKeyFile)
	eraseBytes(privateKey)
	if err != nil {
		return nil, err
	}
	httpClient, err := newClientHTTPClient(endpoint, config.Development, developmentHost)
	if err != nil {
		return nil, err
	}
	return &Client{
		endpoint: endpoint, applicationKey: strings.TrimSpace(config.ApplicationKey), keyID: strings.TrimSpace(config.KeyID),
		privateKeyFile: privateKeyFile, http: httpClient, now: func() time.Time { return time.Now().UTC() },
		random: rand.Reader, cache: map[string]Token{},
	}, nil
}

func (client *Client) Token(ctx context.Context, tenantID, audience string, grants []Grant) (Token, error) {
	if client == nil || ctx == nil {
		return Token{}, ErrExchange
	}
	tenantID = strings.TrimSpace(tenantID)
	audience = strings.TrimSpace(audience)
	grants, err := normalizeClientGrants(grants)
	if err != nil || !identifierPattern.MatchString(tenantID) || !identifierPattern.MatchString(audience) {
		return Token{}, ErrExchange
	}
	now := client.now().UTC()
	if now.IsZero() {
		return Token{}, ErrExchange
	}
	key := tokenCacheKey(tenantID, audience, grants)
	client.mutex.Lock()
	defer client.mutex.Unlock()
	if cached, found := client.cache[key]; found && cached.expiresAt.After(now.Add(serviceTokenRefreshMargin)) {
		return cached, nil
	}
	token, err := client.exchange(ctx, tenantID, audience, grants, now)
	if err != nil {
		delete(client.cache, key)
		return Token{}, err
	}
	if len(client.cache) >= maximumTokenCacheEntries {
		client.removeExpired(now)
		if len(client.cache) >= maximumTokenCacheEntries {
			return Token{}, ErrExchange
		}
	}
	client.cache[key] = token
	return token, nil
}

func (client *Client) exchange(ctx context.Context, tenantID, audience string, grants []Grant, issuedAt time.Time) (Token, error) {
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(client.random, nonce); err != nil {
		return Token{}, ErrExchange
	}
	defer eraseBytes(nonce)
	privateKey, err := readPrivateKey(client.privateKeyFile)
	if err != nil {
		return Token{}, ErrExchange
	}
	defer eraseBytes(privateKey)
	payload := exchangeSigningPayload(tenantID, client.applicationKey, client.keyID, audience, grants, issuedAt, nonce)
	signature := ed25519.Sign(privateKey, payload)
	defer eraseBytes(signature)
	input := exchangeClientRequest{
		TenantID: tenantID, ApplicationKey: client.applicationKey, KeyID: client.keyID, Audience: audience, Grants: grants,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), IssuedAtMillis: issuedAt.UnixMilli(),
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
	body, err := json.Marshal(input)
	if err != nil {
		return Token{}, ErrExchange
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint.String()+exchangePath, bytes.NewReader(body))
	if err != nil {
		return Token{}, ErrExchange
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return Token{}, ErrExchange
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !exactJSONContentType(response.Header.Get("Content-Type")) ||
		response.ContentLength > maximumExchangeResponseSize {
		_, _ = io.CopyN(io.Discard, response.Body, 4096)
		return Token{}, ErrExchange
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumExchangeResponseSize+1))
	if err != nil || len(content) == 0 || len(content) > maximumExchangeResponseSize {
		return Token{}, ErrExchange
	}
	defer eraseBytes(content)
	var output exchangeClientResponse
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&output) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return Token{}, ErrExchange
	}
	expiresAt := time.UnixMilli(output.ExpiresAtMillis).UTC()
	if output.TokenType != "Bearer" || output.TenantID != tenantID || output.ApplicationKey != client.applicationKey ||
		output.Audience != audience || !slices.Equal(output.Grants, grants) || output.Assurance != WorkloadKeyAssurance ||
		!authorizationRevisionPattern.MatchString(output.AuthorizationRevision) ||
		output.AccessToken == "" || strings.TrimSpace(output.AccessToken) != output.AccessToken ||
		strings.ContainsAny(output.AccessToken, " \t\r\n") || len(output.AccessToken) > maxTokenBytes ||
		!expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxTokenTTL {
		return Token{}, ErrExchange
	}
	return Token{
		accessToken: output.AccessToken, expiresAt: expiresAt,
		authorizationRevision: output.AuthorizationRevision,
	}, nil
}

func (client *Client) removeExpired(now time.Time) {
	for key, token := range client.cache {
		if !token.expiresAt.After(now.Add(serviceTokenRefreshMargin)) {
			delete(client.cache, key)
		}
	}
}

type exchangeClientRequest struct {
	TenantID       string  `json:"tenant_id"`
	ApplicationKey string  `json:"application_key"`
	KeyID          string  `json:"key_id"`
	Audience       string  `json:"audience"`
	Grants         []Grant `json:"grants"`
	Nonce          string  `json:"nonce"`
	IssuedAtMillis int64   `json:"issued_at_ms"`
	Signature      string  `json:"signature"`
}

type exchangeClientResponse struct {
	AccessToken           string  `json:"access_token"`
	TokenType             string  `json:"token_type"`
	ExpiresAtMillis       int64   `json:"expires_at_ms"`
	TenantID              string  `json:"tenant_id"`
	ApplicationKey        string  `json:"application_key"`
	Audience              string  `json:"audience"`
	AuthorizationRevision string  `json:"authorization_revision"`
	Grants                []Grant `json:"grants"`
	Assurance             string  `json:"assurance"`
}

func exchangeSigningPayload(
	tenantID, applicationKey, keyID, audience string,
	grants []Grant,
	issuedAt time.Time,
	nonce []byte,
) []byte {
	parts := []string{
		ExchangeContractVersion, tenantID, applicationKey, keyID, audience,
		strconv.FormatInt(issuedAt.UTC().UnixMilli(), 10), base64.RawURLEncoding.EncodeToString(nonce),
	}
	for _, grant := range grants {
		parts = append(parts, "grant:"+base64.RawURLEncoding.EncodeToString([]byte(grant.Resource))+":"+
			base64.RawURLEncoding.EncodeToString([]byte(grant.Action)))
	}
	return []byte(strings.Join(parts, "\n"))
}

func normalizeClientGrants(values []Grant) ([]Grant, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, ErrExchange
	}
	result := make([]Grant, len(values))
	for index, value := range values {
		result[index] = value.normalize()
		if result[index].validate() != nil {
			return nil, ErrExchange
		}
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].Resource == result[right].Resource {
			return result[left].Action < result[right].Action
		}
		return result[left].Resource < result[right].Resource
	})
	for index := 1; index < len(result); index++ {
		if result[index] == result[index-1] {
			return nil, ErrExchange
		}
	}
	return result, nil
}

func tokenCacheKey(tenantID, audience string, grants []Grant) string {
	var value strings.Builder
	value.WriteString(tenantID)
	value.WriteByte(0)
	value.WriteString(audience)
	for _, grant := range grants {
		value.WriteByte(0)
		value.WriteString(grant.Resource)
		value.WriteByte(0)
		value.WriteString(grant.Action)
	}
	return value.String()
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	content, err := securefile.Read(path, securefile.Policy{
		Label: "service identity private key", Maximum: maximumPrivateKeyFileSize, Private: true,
	})
	if err != nil || len(content) == 0 || len(content) > maximumPrivateKeyFileSize {
		eraseBytes(content)
		return nil, errors.New("service identity private key file is invalid")
	}
	encoded := bytes.TrimSpace(content)
	decoded := make([]byte, base64.RawURLEncoding.DecodedLen(len(encoded)))
	decodedLength, err := base64.RawURLEncoding.Decode(decoded, encoded)
	if err != nil {
		eraseBytes(decoded)
		decoded = make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
		decodedLength, err = base64.StdEncoding.Decode(decoded, encoded)
	}
	eraseBytes(content)
	if err == nil {
		decoded = decoded[:decodedLength]
	}
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		eraseBytes(decoded)
		return nil, errors.New("service identity private key is invalid")
	}
	privateKey := ed25519.NewKeyFromSeed(decoded[:ed25519.SeedSize])
	if !bytes.Equal(privateKey, decoded) {
		eraseBytes(privateKey)
		eraseBytes(decoded)
		return nil, errors.New("service identity private keypair is inconsistent")
	}
	eraseBytes(decoded)
	return privateKey, nil
}

func validateClientEndpoint(raw string, development bool, developmentHost string) (*url.URL, error) {
	endpoint, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.RawPath != "" || endpoint.Path != "" && endpoint.Path != "/" {
		return nil, errors.New("service identity endpoint is invalid")
	}
	host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
	scheme := strings.ToLower(endpoint.Scheme)
	loopbackHost := host == "localhost" || host == "127.0.0.1" || host == "::1"
	developmentServiceHost := development && developmentHost != "" && host == developmentHost
	developmentHTTP := development && scheme == "http" && (loopbackHost || developmentServiceHost)
	if host == "" || scheme != "https" && !developmentHTTP || loopbackHost && !development {
		return nil, errors.New("service identity endpoint must use HTTPS")
	}
	port := endpoint.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsedPort == 0 {
		return nil, errors.New("service identity endpoint port is invalid")
	}
	endpoint.Scheme = scheme
	endpoint.Host = net.JoinHostPort(host, port)
	endpoint.Path = ""
	return endpoint, nil
}

func newClientHTTPClient(endpoint *url.URL, development bool, developmentHost string) (*http.Client, error) {
	if endpoint == nil {
		return nil, errors.New("service identity endpoint is required")
	}
	host, port := endpoint.Hostname(), endpoint.Port()
	developmentServiceHost := development && developmentHost != "" && host == developmentHost
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, ErrExchange
			}
			addressHost, addressPort, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(strings.TrimSuffix(addressHost, "."), host) || addressPort != port {
				return nil, ErrExchange
			}
			addresses, err := resolveClientAddresses(ctx, host)
			if err != nil || len(addresses) == 0 {
				return nil, ErrExchange
			}
			for _, candidate := range addresses {
				if !allowedClientAddress(candidate, development, developmentServiceHost) {
					return nil, ErrExchange
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addresses[0].String(), port))
		},
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: host,
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func resolveClientAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address.Unmap()}, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	result := make([]netip.Addr, 0, len(addresses))
	seen := map[netip.Addr]struct{}{}
	for _, address := range addresses {
		address = address.Unmap()
		if _, found := seen[address]; !found {
			seen[address] = struct{}{}
			result = append(result, address)
		}
	}
	slices.SortFunc(result, func(left, right netip.Addr) int { return left.Compare(right) })
	return result, nil
}

func allowedClientAddress(address netip.Addr, development bool, developmentServiceHost bool) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || carrierGradeNAT.Contains(address) || wellKnownNAT64.Contains(address) ||
		localUseNAT64.Contains(address) || address == azureFabricIPv4 ||
		address == awsMetadataIPv6 || address == gcpMetadataIPv6 {
		return false
	}
	if address.IsLoopback() {
		return development
	}
	if developmentServiceHost {
		return address.IsPrivate()
	}
	return true
}

func normalizeDevelopmentHost(raw string, development bool) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" {
		return "", nil
	}
	if !development || net.ParseIP(host) != nil || host == "localhost" || len(host) > 253 {
		return "", errors.New("service identity development host is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("service identity development host is invalid")
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return "", errors.New("service identity development host is invalid")
		}
	}
	return host, nil
}

func exactJSONContentType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(strings.TrimSpace(value))
	return err == nil && mediaType == "application/json" && len(parameters) == 0
}

func eraseBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func (client *Client) String() string {
	if client == nil {
		return "serviceidentity.Client<nil>"
	}
	return fmt.Sprintf("serviceidentity.Client{endpoint:%q, application:%q, key:%q, private_key:[redacted], cache:[redacted]}",
		client.endpoint.String(), client.applicationKey, client.keyID)
}

func (client *Client) GoString() string { return client.String() }
