/*
 * Teleport
 * Copyright (C) 2023  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// Local change: OIDC login for OSS builds.
//
// Teleport OSS defines the OIDCService interface (lib/auth/oidc.go) but ships
// no implementation; Teleport Enterprise registers one. This file provides an
// implementation so that `oidc` connectors (in particular Google Workspace)
// work in our self-built binaries.
//
// Parts of the logic (claim merging, e-mail verification, ACR validation,
// user creation, diagnostics) are ported from Teleport's own OSS OIDC code as
// it existed before commit 7b4c99b491 (2022-12-06, Teleport 12.0.0-dev),
// which was licensed under the Apache License, Version 2.0. That code used
// the deprecated coreos/go-oidc v1 API; this port uses go-oidc/v3 and
// golang.org/x/oauth2 and adds PKCE, nonce binding and max_age checks.

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gravitational/trace"
	"golang.org/x/oauth2"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	apiutils "github.com/gravitational/teleport/api/utils"
	"github.com/gravitational/teleport/api/utils/keys/hardwarekey"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/authz"
	"github.com/gravitational/teleport/lib/client/sso"
	"github.com/gravitational/teleport/lib/defaults"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/loginrule"
	"github.com/gravitational/teleport/lib/services"
	"github.com/gravitational/teleport/lib/utils"
)

// ErrOSSOIDCNoRoles is returned when no Teleport role is mapped from the claims.
var ErrOSSOIDCNoRoles = trace.AccessDenied("No roles mapped from claims. The mappings may contain typos.")

const (
	// ossOIDCProviderCacheTTL is how long the discovered provider metadata
	// (endpoints; the JWKS is cached and refreshed by go-oidc itself) is reused.
	ossOIDCProviderCacheTTL = time.Hour
	// ossOIDCAuthTimeSkew is the clock skew tolerated when checking max_age.
	ossOIDCAuthTimeSkew = time.Minute
)

// OSSOIDCService implements OIDCService for OSS builds.
type OSSOIDCService struct {
	auth   *Server
	logger *slog.Logger

	// httpClient is used for all requests to the identity provider
	// (discovery, JWKS, token, userinfo). Overridable in tests.
	httpClient *http.Client

	// google holds the endpoints of the Google Workspace APIs (overridable
	// for tests against a fake Google).
	google googleWorkspaceEndpoints

	mu        sync.Mutex
	providers map[string]ossOIDCCachedProvider
}

type ossOIDCCachedProvider struct {
	provider *oidc.Provider
	fetched  time.Time
}

// NewOSSOIDCService returns an OIDCService backed by the given auth server.
func NewOSSOIDCService(a *Server) *OSSOIDCService {
	return &OSSOIDCService{
		auth:       a,
		logger:     a.logger.With(teleport.ComponentKey, "oidc"),
		httpClient: &http.Client{Timeout: 30 * time.Second},
		google:     googleWorkspaceEndpointsFromEnv(),
		providers:  make(map[string]ossOIDCCachedProvider),
	}
}

var _ OIDCService = (*OSSOIDCService)(nil)

// clientContext returns ctx carrying the HTTP client used for IdP requests.
func (s *OSSOIDCService) clientContext(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, s.httpClient)
}

// getProvider returns the (cached) OIDC provider metadata for issuer.
func (s *OSSOIDCService) getProvider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	now := s.auth.GetClock().Now()

	s.mu.Lock()
	cached, ok := s.providers[issuer]
	s.mu.Unlock()
	if ok && now.Sub(cached.fetched) < ossOIDCProviderCacheTTL {
		return cached.provider, nil
	}

	// The provider keeps the context for its remote key set, so it must not
	// be bound to the request context.
	discoveryCtx, cancel := context.WithTimeout(s.clientContext(context.Background()), 30*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(discoveryCtx, issuer)
	if err != nil {
		return nil, trace.Wrap(err, "failed to discover OIDC provider %q", issuer)
	}

	s.mu.Lock()
	s.providers[issuer] = ossOIDCCachedProvider{provider: provider, fetched: now}
	s.mu.Unlock()
	return provider, nil
}

// getConnector loads the connector for the request (or builds the ephemeral
// one used by the SSO test flow).
func (s *OSSOIDCService) getConnector(ctx context.Context, req types.OIDCAuthRequest) (types.OIDCConnector, error) {
	if req.SSOTestFlow {
		if req.ConnectorSpec == nil {
			return nil, trace.BadParameter("ConnectorSpec cannot be nil for SSOTestFlow")
		}
		if req.ConnectorID == "" {
			return nil, trace.BadParameter("ConnectorID cannot be empty")
		}
		connector, err := types.NewOIDCConnector(req.ConnectorID, *req.ConnectorSpec)
		return connector, trace.Wrap(err)
	}

	connector, err := s.auth.GetOIDCConnector(ctx, req.ConnectorID, true)
	return connector, trace.Wrap(err)
}

func ossOIDCOAuth2Config(connector types.OIDCConnector, provider *oidc.Provider, redirectURL string) *oauth2.Config {
	endpoint := provider.Endpoint()
	// For OIDC, Ping and Okta reject the default client_secret_basic method.
	switch connector.GetProvider() {
	case teleport.Ping, teleport.Okta:
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}

	return &oauth2.Config{
		ClientID:     connector.GetClientID(),
		ClientSecret: connector.GetClientSecret(),
		Endpoint:     endpoint,
		RedirectURL:  redirectURL,
		// "openid" makes this an OIDC request, "email" is needed for usernames.
		Scopes: apiutils.Deduplicate(append([]string{oidc.ScopeOpenID, "email"}, connector.GetScope()...)),
	}
}

// ossOIDCNonce derives the nonce sent to the IdP from the (secret, stored)
// state token, binding the returned ID token to this auth request.
func ossOIDCNonce(stateToken string) string {
	sum := sha256.Sum256([]byte("teleport-oss-oidc-nonce:" + stateToken))
	return hex.EncodeToString(sum[:])
}

func ossOIDCPKCEEnabled(connector types.OIDCConnector) bool {
	return connector.GetPKCEMode() != constants.OIDCPKCEModeDisabled
}

// CreateOIDCAuthRequest creates and stores an OIDC auth request and returns it
// with RedirectURL set to the IdP's authorization URL.
func (s *OSSOIDCService) CreateOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	connector, err := s.getConnector(ctx, req)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	// Requests for a client session (tsh login) redirect the browser to the
	// client after authentication, so the target must be validated. Web
	// session requests originate from the proxy and are trusted.
	if !req.CreateWebSession {
		ceremonyType := sso.CeremonyTypeLogin
		if req.SSOTestFlow {
			ceremonyType = sso.CeremonyTypeTest
		}
		if err := sso.ValidateClientRedirect(req.ClientRedirectURL, ceremonyType, connector.GetClientRedirectSettings()); err != nil {
			return nil, trace.Wrap(err, InvalidClientRedirectErrorMessage)
		}
	}

	if err := s.prepareAuthRequest(ctx, connector, &req); err != nil {
		return nil, trace.Wrap(err)
	}
	s.logger.DebugContext(ctx, "Creating OIDC auth request", "connector", connector.GetName(), "redirect_url", req.RedirectURL)

	if err := s.auth.Services.CreateOIDCAuthRequest(ctx, req, defaults.OIDCAuthRequestTTL); err != nil {
		return nil, trace.Wrap(err)
	}
	return &req, nil
}

// prepareAuthRequest sets the request's state token and PKCE verifier and its
// RedirectURL to the IdP's authorization URL.
func (s *OSSOIDCService) prepareAuthRequest(ctx context.Context, connector types.OIDCConnector, req *types.OIDCAuthRequest) error {
	var err error
	req.StateToken, err = utils.CryptoRandomHex(defaults.TokenLenBytes)
	if err != nil {
		return trace.Wrap(err)
	}

	redirectURL, err := services.GetRedirectURL(connector, req.ProxyAddress)
	if err != nil {
		return trace.Wrap(err)
	}

	provider, err := s.getProvider(ctx, connector.GetIssuerURL())
	if err != nil {
		return trace.Wrap(err)
	}
	config := ossOIDCOAuth2Config(connector, provider, redirectURL)

	opts := []oauth2.AuthCodeOption{
		oauth2.AccessTypeOnline,
		oidc.Nonce(ossOIDCNonce(req.StateToken)),
	}
	if prompt := connector.GetPrompt(); prompt != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", prompt))
	}
	if acr := connector.GetACR(); acr != "" {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", acr))
	}
	if maxAge, ok := connector.GetMaxAge(); ok {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(int64(maxAge/time.Second), 10)))
	}
	if req.LoginHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", req.LoginHint))
	}
	if ossOIDCPKCEEnabled(connector) {
		req.PkceVerifier = oauth2.GenerateVerifier()
		opts = append(opts, oauth2.S256ChallengeOption(req.PkceVerifier))
	}

	req.RedirectURL = config.AuthCodeURL(req.StateToken, opts...)
	return nil
}

// CreateOIDCAuthRequestForMFA is not supported: SSO as an MFA method is out of
// scope for the OSS implementation. Users keep local MFA devices instead.
func (s *OSSOIDCService) CreateOIDCAuthRequestForMFA(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	return nil, trace.NotImplemented("OIDC as an MFA method is not supported by this Teleport build; register a local MFA device instead")
}

// ValidateOIDCAuthCallback is called by the proxy with the query parameters
// the IdP redirected to. On success it returns the user, session and/or certs.
func (s *OSSOIDCService) ValidateOIDCAuthCallback(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	event := &apievents.UserLogin{
		Metadata: apievents.Metadata{
			Type: events.UserLoginEvent,
		},
		Method:             events.LoginMethodOIDC,
		ConnectionMetadata: authz.ConnectionMetadata(ctx),
	}

	diagCtx := NewSSODiagContext(types.KindOIDC, s.auth)

	auth, err := s.validateOIDCAuthCallback(ctx, diagCtx, q)
	diagCtx.Info.Error = trace.UserMessage(err)
	event.AppliedLoginRules = diagCtx.Info.AppliedLoginRules

	diagCtx.WriteToBackend(ctx)

	if claims := diagCtx.Info.OIDCClaims; claims != nil {
		attributes, encErr := apievents.EncodeMap(claims)
		if encErr != nil {
			event.Status.UserMessage = fmt.Sprintf("Failed to encode identity attributes: %v", encErr.Error())
			s.logger.DebugContext(ctx, "Failed to encode identity attributes", "error", encErr)
		} else {
			event.IdentityAttributes = attributes
		}
	}

	if err != nil {
		event.Code = events.UserSSOLoginFailureCode
		if diagCtx.Info.TestFlow {
			event.Code = events.UserSSOTestFlowLoginFailureCode
		}
		event.Status.Success = false
		event.Status.Error = trace.Unwrap(err).Error()
		event.Status.UserMessage = err.Error()

		if err := s.auth.emitter.EmitAuditEvent(ctx, event); err != nil {
			s.logger.WarnContext(ctx, "Failed to emit OIDC login failed event", "error", err)
		}
		return nil, trace.Wrap(err)
	}

	event.Code = events.UserSSOLoginCode
	if diagCtx.Info.TestFlow {
		event.Code = events.UserSSOTestFlowLoginCode
	}
	event.User = auth.Username
	event.Status.Success = true

	if err := s.auth.emitter.EmitAuditEvent(ctx, event); err != nil {
		s.logger.WarnContext(ctx, "Failed to emit OIDC login event", "error", err)
	}
	return auth, nil
}

func (s *OSSOIDCService) validateOIDCAuthCallback(ctx context.Context, diagCtx *SSODiagContext, q url.Values) (*authclient.OIDCAuthResponse, error) {
	if errParam := q.Get("error"); errParam != "" {
		// Try to find the request so the error gets logged against it.
		if state := q.Get("state"); state != "" {
			diagCtx.RequestID = state
			if req, err := s.auth.Services.GetOIDCAuthRequest(ctx, state); err == nil {
				diagCtx.Info.TestFlow = req.SSOTestFlow
			}
		}
		oauthErr := trace.OAuth2("invalid_request", errParam, q)
		return nil, trace.WithUserMessage(oauthErr, "OIDC provider returned error: %v [%v]", q.Get("error_description"), errParam)
	}

	code := q.Get("code")
	if code == "" {
		oauthErr := trace.OAuth2("invalid_request", "code query param must be set", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}

	stateToken := q.Get("state")
	if stateToken == "" {
		oauthErr := trace.OAuth2("invalid_request", "missing state query param", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}
	diagCtx.RequestID = stateToken

	req, err := s.auth.Services.GetOIDCAuthRequest(ctx, stateToken)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC Auth Request.")
	}
	diagCtx.Info.TestFlow = req.SSOTestFlow

	connector, err := s.getConnector(ctx, *req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC connector.")
	}

	claims, subject, expiry, err := s.getClaims(ctx, connector, req, code)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to extract OIDC claims.")
	}
	diagCtx.Info.OIDCClaims = types.OIDCClaims(claims)

	if !connector.GetAllowUnverifiedEmail() {
		if err := ossOIDCCheckEmailVerified(claims); err != nil {
			return nil, trace.Wrap(err, "OIDC provider did not verify email.")
		}
	}

	if acr := connector.GetACR(); acr != "" {
		if err := ossOIDCValidateACR(acr, connector.GetProvider(), claims); err != nil {
			return nil, trace.Wrap(err, "OIDC ACR validation failure.")
		}
	}

	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	diagCtx.Info.OIDCIdentity = &types.OIDCIdentity{
		ID:        subject,
		Name:      name,
		Email:     email,
		ExpiresAt: expiry,
	}

	if len(connector.GetClaimsToRoles()) == 0 {
		return nil, trace.WithUserMessage(
			trace.BadParameter("no claims to roles mapping, check connector documentation"),
			"Claims-to-roles mapping is empty, SSO user will never have any roles.")
	}
	diagCtx.Info.OIDCClaimsToRoles = connector.GetClaimsToRoles()

	// Calculate (figure out name, roles, traits, session TTL) of user and
	// create the user in the backend.
	params, err := s.calculateOIDCUser(ctx, diagCtx, connector, claims, subject, req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to calculate user attributes.")
	}

	diagCtx.Info.CreateUserParams = &types.CreateUserParams{
		ConnectorName: params.ConnectorName,
		Username:      params.Username,
		KubeGroups:    params.KubeGroups,
		KubeUsers:     params.KubeUsers,
		Roles:         params.Roles,
		Traits:        params.Traits,
		SessionTTL:    types.Duration(params.SessionTTL),
	}

	user, err := s.createOIDCUser(ctx, params, req.SSOTestFlow)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to create user from provided parameters.")
	}

	identity := types.ExternalIdentity{
		ConnectorID: params.ConnectorName,
		Username:    params.Username,
		UserID:      params.UserID,
	}

	// In test flow skip signing and creating web sessions.
	if req.SSOTestFlow {
		diagCtx.Info.Success = true
		return &authclient.OIDCAuthResponse{
			Req:      ossOIDCAuthRequestFromProto(req),
			Identity: identity,
			Username: params.Username,
		}, nil
	}

	if err := s.auth.CallLoginHooks(ctx, user); err != nil {
		return nil, trace.Wrap(err)
	}

	userState, err := s.auth.GetUserOrLoginState(ctx, user.GetName())
	if err != nil {
		return nil, trace.Wrap(err)
	}

	return s.makeOIDCAuthResponse(ctx, req, userState, identity, params.SessionTTL)
}

// getClaims exchanges the code, verifies the ID token and returns the ID token
// claims merged with the UserInfo claims (and Google Workspace groups).
func (s *OSSOIDCService) getClaims(ctx context.Context, connector types.OIDCConnector, req *types.OIDCAuthRequest, code string) (claims map[string]any, subject string, expiry time.Time, err error) {
	provider, err := s.getProvider(ctx, connector.GetIssuerURL())
	if err != nil {
		return nil, "", time.Time{}, trace.Wrap(err)
	}

	redirectURL, err := services.GetRedirectURL(connector, req.ProxyAddress)
	if err != nil {
		return nil, "", time.Time{}, trace.Wrap(err)
	}
	config := ossOIDCOAuth2Config(connector, provider, redirectURL)

	httpCtx := s.clientContext(ctx)

	var exchangeOpts []oauth2.AuthCodeOption
	if req.PkceVerifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.VerifierOption(req.PkceVerifier))
	}
	token, err := config.Exchange(httpCtx, code, exchangeOpts...)
	if err != nil {
		return nil, "", time.Time{}, trace.Wrap(err, "failed to exchange the authorization code; the client_id and/or client_secret may be incorrect")
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, "", time.Time{}, trace.BadParameter("OIDC provider returned no id_token")
	}

	// Verifies signature (provider JWKS), issuer, audience and expiry.
	verifier := provider.Verifier(&oidc.Config{
		ClientID: connector.GetClientID(),
		Now:      s.auth.GetClock().Now,
	})
	idToken, err := verifier.Verify(httpCtx, rawIDToken)
	if err != nil {
		return nil, "", time.Time{}, trace.Wrap(err, "unable to verify OIDC ID token")
	}
	if idToken.Nonce != ossOIDCNonce(req.StateToken) {
		return nil, "", time.Time{}, trace.AccessDenied("OIDC ID token nonce does not match the auth request")
	}

	claims = map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, "", time.Time{}, trace.Wrap(err, "unable to parse OIDC ID token claims")
	}

	if maxAge, ok := connector.GetMaxAge(); ok {
		if err := s.checkAuthTime(claims, maxAge); err != nil {
			return nil, "", time.Time{}, trace.Wrap(err)
		}
	}

	// Merge UserInfo claims (ID token claims take precedence).
	if provider.UserInfoEndpoint() != "" {
		userInfo, err := provider.UserInfo(httpCtx, oauth2.StaticTokenSource(token))
		if err != nil {
			s.logger.DebugContext(ctx, "UserInfo endpoint failed, using ID token claims only", "error", err)
		} else {
			// Prevent token substitution (OIDC Core section 16.11).
			if userInfo.Subject != idToken.Subject {
				return nil, "", time.Time{}, trace.BadParameter("OIDC claim subjects in UserInfo does not match")
			}
			userInfoClaims := map[string]any{}
			if err := userInfo.Claims(&userInfoClaims); err != nil {
				return nil, "", time.Time{}, trace.Wrap(err, "unable to parse OIDC UserInfo claims")
			}
			for k, v := range userInfoClaims {
				if _, exists := claims[k]; !exists {
					claims[k] = v
				}
			}
		}
	}

	if isGoogleWorkspaceConnector(connector) {
		// Fails closed: no groups lookup, no login.
		if err := s.addGoogleWorkspaceClaims(ctx, connector, claims); err != nil {
			return nil, "", time.Time{}, trace.Wrap(err, "Failed to fetch Google Workspace groups. Check the Google Workspace service account, its domain-wide delegation and the enabled APIs.")
		}
	}

	return claims, idToken.Subject, idToken.Expiry, nil
}

// checkAuthTime enforces the connector's max_age on the auth_time claim.
func (s *OSSOIDCService) checkAuthTime(claims map[string]any, maxAge time.Duration) error {
	authTimeValue, ok := claims["auth_time"].(float64)
	if !ok {
		return trace.AccessDenied("OIDC provider did not return auth_time, required by the connector's max_age")
	}
	authTime := time.Unix(int64(authTimeValue), 0)
	if s.auth.GetClock().Now().Sub(authTime) > maxAge+ossOIDCAuthTimeSkew {
		return trace.AccessDenied("OIDC authentication is older than the connector's max_age; please sign in again")
	}
	return nil
}

func ossOIDCCheckEmailVerified(claims map[string]any) error {
	const claimName = "email_verified"
	unverifiedErr := trace.AccessDenied("email not verified by OIDC provider")

	value, ok := claims[claimName]
	if !ok {
		return nil
	}
	switch v := value.(type) {
	case bool:
		if !v {
			return unverifiedErr
		}
		return nil
	case string:
		switch v {
		case "true":
			return nil
		case "false":
			return unverifiedErr
		}
		return trace.BadParameter("unable to parse oidc claim: %q, must be either 'true' or 'false', got '%s'", claimName, v)
	default:
		return trace.BadParameter("unable to parse oidc claim: %q, must be a string or bool", claimName)
	}
}

// ossOIDCValidateACR validates that the IdP honoured the requested acr value.
func ossOIDCValidateACR(acrValue, identityProvider string, claims map[string]any) error {
	switch identityProvider {
	case teleport.NetIQ:
		tokenAcrMap, ok := claims["acr"].(map[string]any)
		if !ok {
			return trace.BadParameter("acr not found in claims or has unexpected type")
		}
		values, ok := tokenAcrMap["values"].([]any)
		if !ok {
			return trace.BadParameter("acr.values not found in claims or has unexpected type")
		}
		for _, v := range values {
			if s, ok := v.(string); ok && s == acrValue {
				return nil
			}
		}
		return trace.BadParameter("acr claim does not match")
	default:
		claimValue, ok := claims["acr"].(string)
		if !ok {
			return trace.BadParameter("acr claim does not exist")
		}
		if claimValue != acrValue {
			return trace.BadParameter("acr claim does not match")
		}
		return nil
	}
}

// ossOIDCClaimsToTraits converts string and string-list claims to traits.
func ossOIDCClaimsToTraits(claims map[string]any) map[string][]string {
	traits := make(map[string][]string)
	for name, value := range claims {
		switch v := value.(type) {
		case string:
			traits[name] = []string{v}
		case []string:
			traits[name] = append([]string(nil), v...)
		case []any:
			var list []string
			for _, item := range v {
				if s, ok := item.(string); ok {
					list = append(list, s)
				}
			}
			if len(list) > 0 {
				traits[name] = list
			}
		}
	}
	return traits
}

// ossOIDCUsername returns the Teleport username: the connector's
// username_claim if set, the email otherwise.
func ossOIDCUsername(connector types.OIDCConnector, claims map[string]any) (string, error) {
	claimName := connector.GetUsernameClaim()
	if claimName == "" {
		claimName = "email"
	}
	username, ok := claims[claimName].(string)
	if !ok || username == "" {
		return "", trace.BadParameter("The claim %q used for the username was not received from the IdP. Please check the username_claim and scopes of connector %q.", claimName, connector.GetName())
	}
	return username, nil
}

func (s *OSSOIDCService) calculateOIDCUser(ctx context.Context, diagCtx *SSODiagContext, connector types.OIDCConnector, claims map[string]any, subject string, request *types.OIDCAuthRequest) (*CreateUserParams, error) {
	username, err := ossOIDCUsername(connector, claims)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	p := CreateUserParams{
		ConnectorName: connector.GetName(),
		Username:      username,
		UserID:        subject,
	}

	p.Traits = ossOIDCClaimsToTraits(claims)
	diagCtx.Info.OIDCTraitsFromClaims = p.Traits
	diagCtx.Info.OIDCConnectorTraitMapping = connector.GetTraitMappings()

	var warnings []string
	warnings, p.Roles = services.TraitsToRoles(connector.GetTraitMappings(), p.Traits)
	if len(p.Roles) == 0 {
		if len(warnings) != 0 {
			s.logger.WarnContext(ctx, "No roles mapped from claims", "connector", connector.GetName(), "warnings", warnings)
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message:  "No roles mapped for the user",
				Warnings: warnings,
			}
		} else {
			s.logger.WarnContext(ctx, "No roles mapped from claims", "connector", connector.GetName())
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message: "No roles mapped for the user. The mappings may contain typos.",
			}
		}
		return nil, trace.Wrap(ErrOSSOIDCNoRoles)
	}

	evaluationOutput, err := s.auth.GetLoginRuleEvaluator().Evaluate(ctx, &loginrule.EvaluationInput{
		Traits: p.Traits,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	p.Traits = evaluationOutput.Traits
	diagCtx.Info.AppliedLoginRules = evaluationOutput.AppliedRules

	p.KubeGroups = p.Traits[constants.TraitKubeGroups]
	p.KubeUsers = p.Traits[constants.TraitKubeUsers]

	// Pick smaller for role: session TTL from role or requested TTL.
	roles, err := services.FetchRolesWithContext(p.Roles, s.auth, services.RoleTemplateContext{
		Username: p.Username,
		Traits:   p.Traits,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	p.MaxSessionTTL = roles.AdjustSessionTTL(apidefaults.MaxCertDuration)
	p.SessionTTL = utils.MinTTL(p.MaxSessionTTL, request.CertTTL)

	return &p, nil
}

func (s *OSSOIDCService) createOIDCUser(ctx context.Context, p *CreateUserParams, dryRun bool) (types.User, error) {
	s.logger.DebugContext(ctx, "Generating dynamic OIDC identity",
		"connector_name", p.ConnectorName,
		"user_name", p.Username,
		"roles", p.Roles,
		"dry_run", dryRun,
	)

	now := s.auth.GetClock().Now().UTC()
	expires := now.Add(p.SessionTTL)

	user := &types.UserV2{
		Kind:    types.KindUser,
		Version: types.V2,
		Metadata: types.Metadata{
			Name:      p.Username,
			Namespace: apidefaults.Namespace,
			Expires:   &expires,
		},
		Spec: types.UserSpecV2{
			Roles:  p.Roles,
			Traits: p.Traits,
			OIDCIdentities: []types.ExternalIdentity{{
				ConnectorID: p.ConnectorName,
				Username:    p.Username,
				UserID:      p.UserID,
			}},
			CreatedBy: types.CreatedBy{
				User: types.UserRef{Name: teleport.UserSystem},
				Time: now,
				Connector: &types.ConnectorRef{
					Type:     constants.OIDC,
					ID:       p.ConnectorName,
					Identity: p.Username,
				},
			},
		},
	}

	if dryRun {
		return user, nil
	}

	existingUser, err := s.auth.Services.GetUser(ctx, p.Username, false)
	if err != nil && !trace.IsNotFound(err) {
		return nil, trace.Wrap(err)
	}

	if existingUser != nil {
		ref := user.GetCreatedBy().Connector
		if !ref.IsSameProvider(existingUser.GetCreatedBy().Connector) {
			// Never take over a local (e.g. break-glass admin) or other-provider user.
			return nil, trace.AlreadyExists("local user %q already exists and is not an OIDC user", existingUser.GetName())
		}

		user.SetExpiry(SSOUserExpiry(existingUser.Expiry(), now, p.SessionTTL, p.MaxSessionTTL))
		user.SetRevision(existingUser.GetRevision())
		if _, err := s.auth.UpdateUser(ctx, user); err != nil {
			return nil, trace.Wrap(err)
		}
	} else {
		if _, err := s.auth.CreateUser(ctx, user); err != nil {
			return nil, trace.Wrap(err)
		}
	}

	return user, nil
}

// makeOIDCAuthResponse creates the web session and/or certificates, mirroring
// makeGithubAuthResponse.
func (s *OSSOIDCService) makeOIDCAuthResponse(
	ctx context.Context,
	req *types.OIDCAuthRequest,
	userState services.UserState,
	identity types.ExternalIdentity,
	sessionTTL time.Duration,
) (*authclient.OIDCAuthResponse, error) {
	a := s.auth
	resp := authclient.OIDCAuthResponse{
		Req:      ossOIDCAuthRequestFromProto(req),
		Identity: identity,
		Username: userState.GetName(),
	}

	// If the request is coming from a browser, create a web session.
	if req.CreateWebSession {
		session, err := a.CreateWebSessionFromReq(ctx, NewWebSessionRequest{
			User:                 userState.GetName(),
			Roles:                userState.GetRoles(),
			Traits:               userState.GetTraits(),
			SessionTTL:           sessionTTL,
			LoginTime:            a.clock.Now().UTC(),
			LoginIP:              req.ClientLoginIP,
			LoginUserAgent:       req.ClientUserAgent,
			AttestWebSession:     true,
			CreateDeviceWebToken: true,
			Scope:                req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create web session.")
		}
		resp.Session = session
	}

	// If a public key was provided, sign it and return a certificate.
	if len(req.SshPublicKey) != 0 || len(req.TlsPublicKey) != 0 {
		sshCert, tlsCert, err := a.CreateSessionCerts(ctx, &SessionCertsRequest{
			UserState:               userState,
			SessionTTL:              sessionTTL,
			SSHPubKey:               req.SshPublicKey,
			TLSPubKey:               req.TlsPublicKey,
			SSHAttestationStatement: hardwarekey.AttestationStatementFromProto(req.SshAttestationStatement),
			TLSAttestationStatement: hardwarekey.AttestationStatementFromProto(req.TlsAttestationStatement),
			Compatibility:           req.Compatibility,
			RouteToCluster:          req.RouteToCluster,
			KubernetesCluster:       req.KubernetesCluster,
			LoginIP:                 req.ClientLoginIP,
			Scope:                   req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create session certificate.")
		}

		clusterName, err := a.GetClusterName(ctx)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster name.")
		}

		resp.Cert = sshCert
		resp.TLSCert = tlsCert

		// Return the host CA for this cluster only.
		authority, err := a.GetCertAuthority(ctx, types.CertAuthID{
			Type:       types.HostCA,
			DomainName: clusterName.GetClusterName(),
		}, false)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster's host CA.")
		}
		resp.HostSigners = append(resp.HostSigners, authority)
	}

	if o, err := a.ClientOptionsForLogin(userState); err == nil {
		resp.ClientOptions = o
	} else {
		s.logger.WarnContext(ctx, "Failed to calculate client options for OIDC login", "username", userState.GetName(), "error", err)
	}

	return &resp, nil
}

func ossOIDCAuthRequestFromProto(req *types.OIDCAuthRequest) authclient.OIDCAuthRequest {
	return authclient.OIDCAuthRequest{
		ConnectorID:       req.ConnectorID,
		SSHPubKey:         req.SshPublicKey,
		TLSPubKey:         req.TlsPublicKey,
		CSRFToken:         req.CSRFToken,
		CreateWebSession:  req.CreateWebSession,
		ClientRedirectURL: req.ClientRedirectURL,
	}
}
