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

// Local change: tests for the OSS OIDC implementation against a fake Google.

package auth

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gravitational/trace"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/constants"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/auth/internal/fakegoogle"
)

const (
	ossOIDCTestClientID     = "test-client.apps.googleusercontent.com"
	ossOIDCTestClientSecret = "test-secret"
	ossOIDCTestRedirectURL  = "https://proxy.example.com/v1/webapi/oidc/callback"
)

type ossOIDCTestEnv struct {
	svc *OSSOIDCService
	fg  *fakegoogle.Server
	url string
}

func newOSSOIDCTestEnv(t *testing.T) *ossOIDCTestEnv {
	t.Helper()
	fg, err := fakegoogle.New(ossOIDCTestClientID, ossOIDCTestClientSecret)
	require.NoError(t, err)
	ts := httptest.NewServer(fg.Handler())
	t.Cleanup(ts.Close)
	fg.SetIssuer(ts.URL)

	svc := &OSSOIDCService{
		auth:       &Server{clock: clockwork.NewRealClock()},
		logger:     slog.New(slog.DiscardHandler),
		httpClient: ts.Client(),
		google: googleWorkspaceEndpoints{
			TokenURL:              ts.URL + "/token",
			DirectoryEndpoint:     ts.URL + "/directory/",
			CloudIdentityEndpoint: ts.URL + "/cloudidentity/",
		},
		providers: make(map[string]ossOIDCCachedProvider),
	}
	return &ossOIDCTestEnv{svc: svc, fg: fg, url: ts.URL}
}

func ossOIDCTestUser() *fakegoogle.User {
	return &fakegoogle.User{
		Sub:           "110000000000000000001",
		Email:         "alice@example.com",
		Name:          "Alice Example",
		HD:            "example.com",
		EmailVerified: true,
		Groups:        []string{"Engineering@example.com", "ops@example.com", "outside@partner.example"},
	}
}

func (e *ossOIDCTestEnv) connector(t *testing.T, mutate func(*types.OIDCConnectorSpecV3)) types.OIDCConnector {
	t.Helper()
	spec := types.OIDCConnectorSpecV3{
		IssuerURL:    e.url,
		ClientID:     ossOIDCTestClientID,
		ClientSecret: ossOIDCTestClientSecret,
		RedirectURLs: []string{ossOIDCTestRedirectURL},
		ClaimsToRoles: []types.ClaimMapping{
			{Claim: "hd", Value: "example.com", Roles: []string{"access"}},
		},
	}
	if mutate != nil {
		mutate(&spec)
	}
	conn, err := types.NewOIDCConnector("google", spec)
	require.NoError(t, err)
	return conn
}

// authorize runs the browser half of the flow: builds the auth request the
// way CreateOIDCAuthRequest does and follows it to the fake Google, returning
// the request and the callback query parameters.
func (e *ossOIDCTestEnv) authorize(t *testing.T, conn types.OIDCConnector) (*types.OIDCAuthRequest, url.Values) {
	t.Helper()
	req := &types.OIDCAuthRequest{
		ConnectorID:  conn.GetName(),
		ProxyAddress: "proxy.example.com",
		LoginHint:    "alice@example.com",
	}
	require.NoError(t, e.svc.prepareAuthRequest(context.Background(), conn, req))

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(req.RedirectURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)

	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, ossOIDCTestRedirectURL, location.Scheme+"://"+location.Host+location.Path)
	q := location.Query()
	require.Equal(t, req.StateToken, q.Get("state"))
	return req, q
}

func (e *ossOIDCTestEnv) lastLog(t *testing.T, prefix string) string {
	t.Helper()
	log := e.fg.Log()
	for i := len(log) - 1; i >= 0; i-- {
		if strings.HasPrefix(log[i], prefix) {
			return log[i]
		}
	}
	t.Fatalf("no fake Google log entry with prefix %q in %v", prefix, log)
	return ""
}

func TestOSSOIDCAuthRequestURL(t *testing.T) {
	e := newOSSOIDCTestEnv(t)
	conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) {
		s.Prompt = "select_account"
		s.Scope = []string{"profile", "email"}
		s.MaxAge = &types.MaxAge{Value: types.Duration(time.Hour)}
	})
	req := &types.OIDCAuthRequest{ConnectorID: "google", LoginHint: "alice@example.com"}
	require.NoError(t, e.svc.prepareAuthRequest(context.Background(), conn, req))

	u, err := url.Parse(req.RedirectURL)
	require.NoError(t, err)
	q := u.Query()
	require.Equal(t, e.url+"/auth", u.Scheme+"://"+u.Host+u.Path)
	require.Equal(t, ossOIDCTestClientID, q.Get("client_id"))
	require.Equal(t, ossOIDCTestRedirectURL, q.Get("redirect_uri"))
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, "openid email profile", q.Get("scope"))
	require.Equal(t, req.StateToken, q.Get("state"))
	require.Equal(t, ossOIDCNonce(req.StateToken), q.Get("nonce"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.NotEmpty(t, q.Get("code_challenge"))
	require.NotEmpty(t, req.PkceVerifier)
	require.Equal(t, "select_account", q.Get("prompt"))
	require.Equal(t, "3600", q.Get("max_age"))
	require.Equal(t, "alice@example.com", q.Get("login_hint"))
	require.Equal(t, "online", q.Get("access_type"))

	// Each request gets its own state and verifier.
	req2 := &types.OIDCAuthRequest{ConnectorID: "google"}
	require.NoError(t, e.svc.prepareAuthRequest(context.Background(), conn, req2))
	require.NotEqual(t, req.StateToken, req2.StateToken)
	require.NotEqual(t, req.PkceVerifier, req2.PkceVerifier)

	// PKCE can be disabled per connector.
	noPKCE := e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.PKCEMode = string(constants.OIDCPKCEModeDisabled) })
	req3 := &types.OIDCAuthRequest{ConnectorID: "google"}
	require.NoError(t, e.svc.prepareAuthRequest(context.Background(), noPKCE, req3))
	require.Empty(t, req3.PkceVerifier)
	u3, err := url.Parse(req3.RedirectURL)
	require.NoError(t, err)
	require.Empty(t, u3.Query().Get("code_challenge"))
}

func TestOSSOIDCGetClaims(t *testing.T) {
	ctx := context.Background()

	t.Run("success merges userinfo", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		conn := e.connector(t, nil)
		req, q := e.authorize(t, conn)
		require.Contains(t, e.lastLog(t, "auth "), "pkce=true nonce=true login_hint=alice@example.com")

		claims, subject, expiry, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.NoError(t, err)
		require.Equal(t, "110000000000000000001", subject)
		require.WithinDuration(t, time.Now().Add(time.Hour), expiry, time.Minute)
		require.Equal(t, "alice@example.com", claims["email"])
		require.Equal(t, "example.com", claims["hd"])
		require.Equal(t, true, claims["email_verified"])
		require.Equal(t, "en", claims["locale"], "UserInfo-only claims are merged")
		require.Equal(t, "Alice Example", claims["name"])
		require.NotContains(t, claims, "groups", "no groups without a Google Workspace service account")
		require.Contains(t, e.lastLog(t, "token "), "pkce=ok")

		// Authorization codes are single use.
		_, _, _, err = e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.ErrorContains(t, err, "failed to exchange the authorization code")
	})

	t.Run("pkce disabled", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.PKCEMode = string(constants.OIDCPKCEModeDisabled) })
		req, q := e.authorize(t, conn)
		_, _, _, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.NoError(t, err)
		require.Contains(t, e.lastLog(t, "token "), "pkce=none")
	})

	t.Run("wrong pkce verifier", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		conn := e.connector(t, nil)
		req, q := e.authorize(t, conn)
		req.PkceVerifier = strings.Repeat("x", 43)
		_, _, _, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.ErrorContains(t, err, "failed to exchange the authorization code")
		// x/oauth2 retries with client credentials in the body; the code is
		// burnt by the first (PKCE-rejected) attempt.
		require.Contains(t, e.fg.Log(), "token invalid_grant pkce")
	})

	t.Run("wrong client secret", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.ClientSecret = "nope" })
		req, q := e.authorize(t, conn)
		_, _, _, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.ErrorContains(t, err, "client_id and/or client_secret may be incorrect")
		require.Equal(t, "token invalid_client", e.lastLog(t, "token "))
	})

	t.Run("consent denied", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		e.fg.SetFaults(fakegoogle.Faults{DenyConsent: true})
		_, q := e.authorize(t, e.connector(t, nil))
		require.Equal(t, "access_denied", q.Get("error"))
		require.Empty(t, q.Get("code"))
	})

	tokenFaults := []struct {
		name    string
		faults  fakegoogle.Faults
		wantErr string
		check   func(t *testing.T, err error)
	}{
		{name: "bad signature", faults: fakegoogle.Faults{BadSignature: true}, wantErr: "unable to verify OIDC ID token"},
		{name: "wrong issuer", faults: fakegoogle.Faults{WrongIssuer: true}, wantErr: "unable to verify OIDC ID token"},
		{name: "wrong audience", faults: fakegoogle.Faults{WrongAudience: true}, wantErr: "unable to verify OIDC ID token"},
		{name: "expired", faults: fakegoogle.Faults{Expired: true}, wantErr: "unable to verify OIDC ID token"},
		{name: "wrong nonce", faults: fakegoogle.Faults{WrongNonce: true}, wantErr: "nonce does not match", check: func(t *testing.T, err error) {
			require.True(t, trace.IsAccessDenied(err))
		}},
		{name: "no id_token", faults: fakegoogle.Faults{NoIDToken: true}, wantErr: "returned no id_token"},
		{name: "userinfo subject mismatch", faults: fakegoogle.Faults{UserInfoSubMismatch: true}, wantErr: "subjects in UserInfo does not match"},
	}
	for _, tt := range tokenFaults {
		t.Run(tt.name, func(t *testing.T) {
			e := newOSSOIDCTestEnv(t)
			e.fg.SetUser(ossOIDCTestUser())
			e.fg.SetFaults(tt.faults)
			conn := e.connector(t, nil)
			req, q := e.authorize(t, conn)
			_, _, _, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
			require.ErrorContains(t, err, tt.wantErr)
			if tt.check != nil {
				tt.check(t, err)
			}
		})
	}

	t.Run("id token from another auth request", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		e.fg.SetUser(ossOIDCTestUser())
		conn := e.connector(t, nil)
		req1, q1 := e.authorize(t, conn)
		req2, _ := e.authorize(t, conn)
		// Replaying request 1's code against request 2 (different state and
		// verifier) must fail.
		req2.PkceVerifier = req1.PkceVerifier
		_, _, _, err := e.svc.getClaims(ctx, conn, req2, q1.Get("code"))
		require.ErrorContains(t, err, "nonce does not match")
	})

	t.Run("max_age", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) {
			s.MaxAge = &types.MaxAge{Value: types.Duration(time.Hour)}
		})

		fresh := ossOIDCTestUser()
		fresh.AuthTimeAgoSeconds = 60
		e.fg.SetUser(fresh)
		req, q := e.authorize(t, conn)
		_, _, _, err := e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.NoError(t, err)

		stale := ossOIDCTestUser()
		stale.AuthTimeAgoSeconds = int64((2 * time.Hour).Seconds())
		e.fg.SetUser(stale)
		req, q = e.authorize(t, conn)
		_, _, _, err = e.svc.getClaims(ctx, conn, req, q.Get("code"))
		require.ErrorContains(t, err, "older than the connector's max_age")
		require.True(t, trace.IsAccessDenied(err))
	})
}

// googleConnector returns a Google Workspace connector (issuer
// accounts.google.com with a service account) for the groups tests.
func (e *ossOIDCTestEnv) googleConnector(t *testing.T, version string) types.OIDCConnector {
	t.Helper()
	saJSON, err := e.fg.ServiceAccountJSON()
	require.NoError(t, err)
	conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) {
		s.IssuerURL = "https://accounts.google.com"
		s.GoogleServiceAccount = string(saJSON)
		s.GoogleAdminEmail = "admin@example.com"
	})
	conn.(*types.OIDCConnectorV3).Version = version
	return conn
}

func TestOSSOIDCGoogleWorkspaceGroups(t *testing.T) {
	ctx := context.Background()
	claimsFor := func(u *fakegoogle.User) map[string]any {
		return map[string]any{"email": u.Email, "hd": u.HD}
	}

	t.Run("v3 cloud identity transitive groups", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		u.TransitiveGroups = []string{"Engineering@example.com", "all-staff@example.com", "parent@example.com"}
		e.fg.SetUser(u)
		claims := claimsFor(u)
		require.NoError(t, e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), claims))
		require.Equal(t, []string{"engineering@example.com", "all-staff@example.com", "parent@example.com"}, claims["groups"])
		require.Contains(t, e.lastLog(t, "token sa"), "sub=admin@example.com")
		require.Contains(t, e.lastLog(t, "cloudidentity"), `page="2"`, "all pages fetched")
	})

	t.Run("v3 falls back to directory", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		e.fg.SetFaults(fakegoogle.Faults{RejectCloudIdentityScope: true})
		claims := claimsFor(u)
		require.NoError(t, e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), claims))
		// V3 does not filter by domain.
		require.Equal(t, []string{"engineering@example.com", "ops@example.com", "outside@partner.example"}, claims["groups"])
		require.Contains(t, e.lastLog(t, "directory"), "domain= ")
	})

	t.Run("v3 no usable credentials", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		e.fg.SetFaults(fakegoogle.Faults{RejectServiceAccount: true})
		err := e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), claimsFor(u))
		require.ErrorContains(t, err, "invalid Google Workspace credentials")
	})

	t.Run("v3 cloud identity error fails closed", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		e.fg.SetFaults(fakegoogle.Faults{CloudIdentityError: true})
		err := e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), claimsFor(u))
		require.ErrorContains(t, err, "Cloud Identity")
	})

	t.Run("v2 directory filtered by hosted domain", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		claims := claimsFor(u)
		require.NoError(t, e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V2), claims))
		require.Equal(t, []string{"engineering@example.com", "ops@example.com"}, claims["groups"])
	})

	t.Run("v2 requires hd", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		err := e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V2), map[string]any{"email": u.Email})
		require.ErrorContains(t, err, "no `hd`")
	})

	t.Run("v2 directory error fails closed", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		e.fg.SetFaults(fakegoogle.Faults{DirectoryError: true})
		err := e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V2), claimsFor(u))
		require.ErrorContains(t, err, "Directory API")
	})

	t.Run("no groups leaves claim unset", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		u.Groups = nil
		e.fg.SetUser(u)
		claims := claimsFor(u)
		require.NoError(t, e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), claims))
		require.NotContains(t, claims, "groups")
	})

	t.Run("rejects suspicious email", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		for _, email := range []string{"a'b@example.com", `a"b@example.com`, `a\b@example.com`, "a b@example.com", ""} {
			err := e.svc.addGoogleWorkspaceClaims(ctx, e.googleConnector(t, types.V3), map[string]any{"email": email})
			require.Error(t, err, email)
		}
	})

	t.Run("service account from file", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		u := ossOIDCTestUser()
		e.fg.SetUser(u)
		saJSON, err := e.fg.ServiceAccountJSON()
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "sa.json")
		require.NoError(t, os.WriteFile(path, saJSON, 0o600))

		for _, uri := range []string{path, "file://" + path} {
			conn := e.connector(t, func(s *types.OIDCConnectorSpecV3) {
				s.IssuerURL = "https://accounts.google.com"
				s.GoogleServiceAccountURI = uri
				s.GoogleAdminEmail = "admin@example.com"
			})
			claims := claimsFor(u)
			require.NoError(t, e.svc.addGoogleWorkspaceClaims(ctx, conn, claims), uri)
			require.Len(t, claims["groups"], 3, uri)
		}
	})
}

func TestOSSOIDCHelpers(t *testing.T) {
	t.Run("email_verified", func(t *testing.T) {
		for _, tt := range []struct {
			value any
			ok    bool
		}{
			{nil, true}, {true, true}, {"true", true},
			{false, false}, {"false", false}, {"yes", false}, {1.0, false},
		} {
			claims := map[string]any{}
			if tt.value != nil {
				claims["email_verified"] = tt.value
			}
			err := ossOIDCCheckEmailVerified(claims)
			if tt.ok {
				require.NoError(t, err, "%v", tt.value)
			} else {
				require.Error(t, err, "%v", tt.value)
			}
		}
	})

	t.Run("claims to traits", func(t *testing.T) {
		traits := ossOIDCClaimsToTraits(map[string]any{
			"email":          "alice@example.com",
			"groups":         []any{"a@example.com", 7, "b@example.com"},
			"list":           []string{"x"},
			"email_verified": true,
			"empty":          []any{},
		})
		require.Equal(t, map[string][]string{
			"email":  {"alice@example.com"},
			"groups": {"a@example.com", "b@example.com"},
			"list":   {"x"},
		}, traits)
	})

	t.Run("username", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		claims := map[string]any{"email": "alice@example.com", "sub": "123"}
		name, err := ossOIDCUsername(e.connector(t, nil), claims)
		require.NoError(t, err)
		require.Equal(t, "alice@example.com", name)

		name, err = ossOIDCUsername(e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.UsernameClaim = "sub" }), claims)
		require.NoError(t, err)
		require.Equal(t, "123", name)

		_, err = ossOIDCUsername(e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.UsernameClaim = "preferred_username" }), claims)
		require.ErrorContains(t, err, "preferred_username")
	})

	t.Run("acr", func(t *testing.T) {
		require.NoError(t, ossOIDCValidateACR("mfa", "", map[string]any{"acr": "mfa"}))
		require.Error(t, ossOIDCValidateACR("mfa", "", map[string]any{"acr": "pwd"}))
		require.Error(t, ossOIDCValidateACR("mfa", "", map[string]any{}))
		require.NoError(t, ossOIDCValidateACR("mfa", "netiq", map[string]any{"acr": map[string]any{"values": []any{"x", "mfa"}}}))
		require.Error(t, ossOIDCValidateACR("mfa", "netiq", map[string]any{"acr": "mfa"}))
	})

	t.Run("nonce", func(t *testing.T) {
		require.Equal(t, ossOIDCNonce("a"), ossOIDCNonce("a"))
		require.NotEqual(t, ossOIDCNonce("a"), ossOIDCNonce("b"))
		require.NotContains(t, ossOIDCNonce("secret-state"), "secret-state")
	})

	t.Run("service account path", func(t *testing.T) {
		p, err := googleServiceAccountPath("/etc/teleport/sa.json")
		require.NoError(t, err)
		require.Equal(t, "/etc/teleport/sa.json", p)
		p, err = googleServiceAccountPath("file:///etc/teleport/sa.json")
		require.NoError(t, err)
		require.Equal(t, "/etc/teleport/sa.json", p)
		_, err = googleServiceAccountPath("https://example.com/sa.json")
		require.Error(t, err)
	})

	t.Run("google workspace connector detection", func(t *testing.T) {
		e := newOSSOIDCTestEnv(t)
		require.False(t, isGoogleWorkspaceConnector(e.connector(t, nil)))
		require.True(t, isGoogleWorkspaceConnector(e.googleConnector(t, types.V3)))
		plainGoogle := e.connector(t, func(s *types.OIDCConnectorSpecV3) { s.IssuerURL = "https://accounts.google.com" })
		require.False(t, isGoogleWorkspaceConnector(plainGoogle))
	})
}
