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

// Local change: Google Workspace group claims for the OSS OIDC implementation.
//
// Ported from Teleport's OSS lib/auth/oidc_google.go as it existed before
// commit 7b4c99b491 (2022-12-06), licensed under the Apache License 2.0.
// Changes: map-based claims, endpoint overrides for tests, e-mail validation
// before it is put into the Cloud Identity query, fail-closed errors.

package auth

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/gravitational/trace"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	directory "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/cloudidentity/v1"
	"google.golang.org/api/option"

	"github.com/gravitational/teleport/api/types"
)

const (
	// googleWorkspaceIssuerURL is the issuer URL for Google Workspace accounts.
	googleWorkspaceIssuerURL = "https://accounts.google.com"

	// googleGroupsClaim is the claim added for Google Workspace users,
	// containing the e-mail addresses of their Google Groups.
	googleGroupsClaim = "groups"
)

// googleWorkspaceEndpoints overrides the Google API endpoints. Empty values
// mean the real Google endpoints. Only meant for tests against a fake Google.
type googleWorkspaceEndpoints struct {
	// TokenURL is the OAuth2 token endpoint used by the service account.
	TokenURL string
	// DirectoryEndpoint is the base URL of the Admin SDK Directory API.
	DirectoryEndpoint string
	// CloudIdentityEndpoint is the base URL of the Cloud Identity API.
	CloudIdentityEndpoint string
}

// googleWorkspaceEndpointsFromEnv reads the test overrides. They must never be
// set in production.
func googleWorkspaceEndpointsFromEnv() googleWorkspaceEndpoints {
	return googleWorkspaceEndpoints{
		TokenURL:              os.Getenv("TELEPORT_OSS_OIDC_TEST_GOOGLE_TOKEN_URL"),
		DirectoryEndpoint:     os.Getenv("TELEPORT_OSS_OIDC_TEST_GOOGLE_DIRECTORY_ENDPOINT"),
		CloudIdentityEndpoint: os.Getenv("TELEPORT_OSS_OIDC_TEST_GOOGLE_CLOUDIDENTITY_ENDPOINT"),
	}
}

// isGoogleWorkspaceConnector returns true if the connector is an OIDC
// connector for Google Workspace configured to fetch group claims. Without a
// service account it is a plain Google OIDC connector.
func isGoogleWorkspaceConnector(connector types.OIDCConnector) bool {
	return connector.GetIssuerURL() == googleWorkspaceIssuerURL &&
		(connector.GetGoogleServiceAccountURI() != "" || connector.GetGoogleServiceAccount() != "")
}

// addGoogleWorkspaceClaims adds the "groups" claim with the user's Google
// Groups. Any failure is returned, so the login fails closed.
func (s *OSSOIDCService) addGoogleWorkspaceClaims(ctx context.Context, connector types.OIDCConnector, claims map[string]any) error {
	email, ok := claims["email"].(string)
	if !ok || email == "" {
		return trace.BadParameter("no `email` in oauth claims for Google Workspace account")
	}
	if strings.ContainsAny(email, "'\"\\ ") {
		return trace.BadParameter("unexpected characters in Google Workspace e-mail %q", email)
	}

	var groups []string
	switch connector.GetVersion() {
	// V3: try the Cloud Identity API (direct and indirect groups of all
	// domains) first, then fall back to the Admin SDK Directory API (direct
	// groups of all domains).
	case types.V3:
		credentials, err := s.googleWorkspaceCredentials(ctx, connector, cloudidentity.CloudIdentityGroupsReadonlyScope)
		if err != nil {
			return trace.Wrap(err)
		}
		if credentials != nil {
			s.logger.DebugContext(ctx, "Fetching transitive Google groups", "email", email)
			groups, err = s.groupsFromGoogleCloudIdentity(ctx, email, credentials)
			if err != nil {
				return trace.Wrap(err)
			}
			break
		}

		credentials, err = s.googleWorkspaceCredentials(ctx, connector, directory.AdminDirectoryGroupReadonlyScope)
		if err != nil {
			return trace.Wrap(err)
		}
		if credentials == nil {
			return trace.BadParameter("invalid Google Workspace credentials for scopes %v or %v",
				cloudidentity.CloudIdentityGroupsReadonlyScope, directory.AdminDirectoryGroupReadonlyScope)
		}
		s.logger.DebugContext(ctx, "Fetching direct Google groups", "email", email)
		groups, err = s.groupsFromGoogleDirectory(ctx, email, "", credentials)
		if err != nil {
			return trace.Wrap(err)
		}

	// V2: Admin SDK Directory API, direct groups filtered by the hosted domain.
	case types.V2:
		hostedDomain, ok := claims["hd"].(string)
		if !ok || hostedDomain == "" {
			return trace.BadParameter("no `hd` in oauth claims for Google Workspace account")
		}
		credentials, err := s.googleWorkspaceCredentials(ctx, connector, directory.AdminDirectoryGroupReadonlyScope)
		if err != nil {
			return trace.Wrap(err)
		}
		if credentials == nil {
			return trace.BadParameter("invalid Google Workspace credentials for scope %v", directory.AdminDirectoryGroupReadonlyScope)
		}
		s.logger.DebugContext(ctx, "Fetching direct Google groups filtered by domain", "email", email, "domain", hostedDomain)
		groups, err = s.groupsFromGoogleDirectory(ctx, email, hostedDomain, credentials)
		if err != nil {
			return trace.Wrap(err)
		}

	default:
		return trace.BadParameter("OIDC connector resource version %v is not supported", connector.GetVersion())
	}

	if len(groups) > 0 {
		if _, exists := claims[googleGroupsClaim]; !exists {
			claims[googleGroupsClaim] = groups
		}
	}
	s.logger.DebugContext(ctx, "Claims from Google Workspace", "email", email, "groups", groups)
	return nil
}

// googleWorkspaceCredentials returns a token source for the connector's
// service account, impersonating google_admin_email (domain-wide delegation).
// It returns (nil, nil) when no valid token can be obtained for the scopes,
// so the caller can fall back to another API.
func (s *OSSOIDCService) googleWorkspaceCredentials(ctx context.Context, connector types.OIDCConnector, scopes ...string) (oauth2.TokenSource, error) {
	var jsonCredentials []byte
	var loadingMethod string
	switch {
	case connector.GetGoogleServiceAccountURI() != "":
		loadingMethod = "google_service_account_uri"
		path, err := googleServiceAccountPath(connector.GetGoogleServiceAccountURI())
		if err != nil {
			return nil, trace.Wrap(err)
		}
		jsonCredentials, err = os.ReadFile(path)
		if err != nil {
			return nil, trace.Wrap(err)
		}
	case connector.GetGoogleServiceAccount() != "":
		loadingMethod = "google_service_account"
		jsonCredentials = []byte(connector.GetGoogleServiceAccount())
	}

	// Only service_account credentials allow setting an arbitrary Subject.
	jwtConfig, err := google.JWTConfigFromJSON(jsonCredentials, scopes...)
	if err != nil {
		return nil, trace.BadParameter("unable to parse google service account from %v: %v", loadingMethod, err)
	}
	// The Admin SDK Directory API needs admin delegation, the Cloud Identity
	// API an account that can view all groups.
	jwtConfig.Subject = connector.GetGoogleAdminEmail()
	if s.google.TokenURL != "" {
		jwtConfig.TokenURL = s.google.TokenURL
	}

	tokenSource := jwtConfig.TokenSource(s.clientContext(ctx))
	token, err := tokenSource.Token()
	if err != nil || !token.Valid() {
		s.logger.DebugContext(ctx, "Failed to obtain valid Google Workspace credentials", "scopes", scopes, "error", err)
		return nil, nil
	}
	return oauth2.ReuseTokenSource(token, tokenSource), nil
}

// googleServiceAccountPath accepts a plain path or a file:// URI.
func googleServiceAccountPath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", trace.BadParameter("failed to parse google_service_account_uri: %v", err)
	}
	switch u.Scheme {
	case "":
		return uri, nil
	case "file":
		return u.Path, nil
	default:
		return "", trace.BadParameter("google_service_account_uri: unsupported scheme %q, use a file path or file:// URI", u.Scheme)
	}
}

func (s *OSSOIDCService) googleClientOptions(ctx context.Context, tokenSource oauth2.TokenSource, endpoint string) []option.ClientOption {
	opts := []option.ClientOption{
		option.WithHTTPClient(oauth2.NewClient(s.clientContext(ctx), tokenSource)),
	}
	if endpoint != "" {
		opts = append(opts, option.WithEndpoint(endpoint))
	}
	return opts
}

func (s *OSSOIDCService) groupsFromGoogleDirectory(ctx context.Context, email, filterDomain string, tokenSource oauth2.TokenSource) ([]string, error) {
	service, err := directory.NewService(ctx, s.googleClientOptions(ctx, tokenSource, s.google.DirectoryEndpoint)...)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	call := service.Groups.List().UserKey(email)
	if filterDomain != "" {
		call = call.Domain(filterDomain)
	}

	var groups []string
	err = call.Pages(ctx, func(resp *directory.Groups) error {
		if resp == nil {
			return nil
		}
		for _, g := range resp.Groups {
			if g != nil && g.Email != "" {
				groups = append(groups, strings.ToLower(g.Email))
			}
		}
		return nil
	})
	if err != nil {
		return nil, trace.Wrap(err, "Google Admin SDK Directory API")
	}
	return groups, nil
}

func (s *OSSOIDCService) groupsFromGoogleCloudIdentity(ctx context.Context, email string, tokenSource oauth2.TokenSource) ([]string, error) {
	service, err := cloudidentity.NewService(ctx, s.googleClientOptions(ctx, tokenSource, s.google.CloudIdentityEndpoint)...)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	// Query format from
	// https://cloud.google.com/identity/docs/how-to/query-memberships#searching_for_all_group_memberships_of_a_member
	// (the API rejects double quotes here). The e-mail was checked for quotes
	// by the caller.
	call := service.Groups.Memberships.SearchTransitiveGroups("groups/-").
		Query(fmt.Sprintf("member_key_id == '%s' && 'cloudidentity.googleapis.com/groups.discussion_forum' in labels", email))

	var groups []string
	err = call.Pages(ctx, func(resp *cloudidentity.SearchTransitiveGroupsResponse) error {
		if resp == nil {
			return nil
		}
		for _, g := range resp.Memberships {
			if g != nil && g.GroupKey != nil && g.GroupKey.Id != "" {
				groups = append(groups, strings.ToLower(g.GroupKey.Id))
			}
		}
		return nil
	})
	if err != nil {
		return nil, trace.Wrap(err, "Google Cloud Identity API")
	}
	return groups, nil
}
