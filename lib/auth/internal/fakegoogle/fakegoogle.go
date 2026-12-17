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

// Package fakegoogle is a fake Google identity provider for testing the OSS
// OIDC login. It implements OIDC discovery, the authorization and
// token endpoints (with PKCE), JWKS, UserInfo, the service-account JWT bearer
// grant, the Admin SDK Directory groups list and the Cloud Identity
// searchTransitiveGroups call. Faults can be injected to test failure paths.
//
// It only uses the standard library so the companion command can be built
// anywhere. Never use it outside tests.
package fakegoogle

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	directoryScope     = "https://www.googleapis.com/auth/admin.directory.group.readonly"
	cloudIdentityScope = "https://www.googleapis.com/auth/cloud-identity.groups.readonly"
	jwtBearerGrant     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// ServiceAccountEmail is the client_email of the generated service account.
	ServiceAccountEmail = "teleport-sso@fake-project.iam.gserviceaccount.com"
	// groupsPageSize is small so that pagination is exercised.
	groupsPageSize = 2
)

// User is the account that "signs in" at the authorization endpoint.
type User struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
	// HD is the hosted domain claim (Google Workspace); empty for consumer accounts.
	HD string `json:"hd,omitempty"`
	// EmailVerified is a bool or a string ("true"/"false"); nil omits the claim.
	EmailVerified any `json:"email_verified,omitempty"`
	// Groups are the direct group memberships (Directory API).
	Groups []string `json:"groups,omitempty"`
	// TransitiveGroups are returned by Cloud Identity; nil means Groups.
	TransitiveGroups []string `json:"transitive_groups,omitempty"`
	// AuthTimeAgoSeconds sets auth_time to now minus this value.
	AuthTimeAgoSeconds int64 `json:"auth_time_ago_seconds,omitempty"`
	// ACR is put in the acr claim when set.
	ACR string `json:"acr,omitempty"`
}

// Faults inject misbehaviour. The zero value is a well-behaved Google.
type Faults struct {
	DenyConsent              bool `json:"deny_consent,omitempty"`               // /auth redirects with error=access_denied
	BadSignature             bool `json:"bad_signature,omitempty"`              // id_token signed with an unknown key
	WrongIssuer              bool `json:"wrong_issuer,omitempty"`               // id_token iss is not the issuer
	WrongAudience            bool `json:"wrong_audience,omitempty"`             // id_token aud is another client
	Expired                  bool `json:"expired,omitempty"`                    // id_token exp in the past
	WrongNonce               bool `json:"wrong_nonce,omitempty"`                // id_token nonce does not match /auth
	NoIDToken                bool `json:"no_id_token,omitempty"`                // token response without id_token
	UserInfoSubMismatch      bool `json:"userinfo_sub_mismatch,omitempty"`      // /userinfo returns another sub
	DirectoryError           bool `json:"directory_error,omitempty"`            // Directory API 500
	CloudIdentityError       bool `json:"cloud_identity_error,omitempty"`       // Cloud Identity API 500
	RejectCloudIdentityScope bool `json:"reject_cloud_identity_scope,omitempty"` // SA token refused for Cloud Identity
	RejectServiceAccount     bool `json:"reject_service_account,omitempty"`     // SA token always refused
}

type authCode struct {
	clientID      string
	redirectURI   string
	nonce         string
	codeChallenge string
	user          User
	expires       time.Time
}

type accessToken struct {
	user    *User  // set for user tokens
	scope   string // set for service-account tokens
	subject string // impersonated admin for service-account tokens
}

// Server is the fake Google.
type Server struct {
	clientID     string
	clientSecret string

	signingKey *rsa.PrivateKey
	rogueKey   *rsa.PrivateKey
	saKey      *rsa.PrivateKey
	kid        string

	mu     sync.Mutex
	issuer string
	user   *User
	faults Faults
	codes  map[string]authCode
	tokens map[string]accessToken
	log    []string
}

// New returns a fake Google for the given OAuth client. Call SetIssuer with
// the base URL it is served at before use.
func New(clientID, clientSecret string) (*Server, error) {
	s := &Server{
		clientID:     clientID,
		clientSecret: clientSecret,
		kid:          "fake-google-1",
		codes:        make(map[string]authCode),
		tokens:       make(map[string]accessToken),
	}
	for _, k := range []**rsa.PrivateKey{&s.signingKey, &s.rogueKey, &s.saKey} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		*k = key
	}
	return s, nil
}

// SetIssuer sets the issuer (base URL, no trailing slash).
func (s *Server) SetIssuer(issuer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuer = strings.TrimSuffix(issuer, "/")
}

// SetUser sets the account that signs in. nil makes /auth deny access.
func (s *Server) SetUser(u *User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user = u
}

// SetFaults replaces the injected faults.
func (s *Server) SetFaults(f Faults) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = f
}

// Log returns the requests seen, e.g. "token code pkce=ok".
func (s *Server) Log() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

func (s *Server) logf(format string, args ...any) {
	s.log = append(s.log, fmt.Sprintf(format, args...))
}

// ServiceAccountJSON returns a service account key file whose assertions this
// fake accepts.
func (s *Server) ServiceAccountJSON() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(s.saKey)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	issuer := s.issuer
	s.mu.Unlock()
	return json.MarshalIndent(map[string]string{
		"type":           "service_account",
		"project_id":     "fake-project",
		"private_key_id": "fake-sa-1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   ServiceAccountEmail,
		"client_id":      "100000000000000000001",
		"token_uri":      issuer + "/token",
	}, "", "  ")
}

// Handler returns the HTTP handler. Paths:
//
//	/.well-known/openid-configuration, /auth, /token, /certs, /userinfo
//	/directory/admin/directory/v1/groups                (Directory API base: /directory/)
//	/cloudidentity/v1/groups/-/memberships:searchTransitiveGroups (base: /cloudidentity/)
//	control: POST /_user, POST /_faults, GET /_service_account.json, GET /_log
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("/auth", s.authorize)
	mux.HandleFunc("/token", s.token)
	mux.HandleFunc("/certs", s.certs)
	mux.HandleFunc("/userinfo", s.userinfo)
	mux.HandleFunc("/directory/", s.directoryGroups)
	mux.HandleFunc("/cloudidentity/", s.cloudIdentityGroups)
	mux.HandleFunc("/_user", s.controlUser)
	mux.HandleFunc("/_faults", s.controlFaults)
	mux.HandleFunc("/_service_account.json", func(w http.ResponseWriter, r *http.Request) {
		data, err := s.ServiceAccountJSON()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})
	mux.HandleFunc("/_log", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Log())
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func randomToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	issuer := s.issuer
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/auth",
		"token_endpoint":                        issuer + "/token",
		"userinfo_endpoint":                     issuer + "/userinfo",
		"jwks_uri":                              issuer + "/certs",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"code_challenge_methods_supported":      []string{"plain", "S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
	})
}

// authorize signs the configured user in without any UI.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	target, err := url.Parse(redirectURI)
	if err != nil || redirectURI == "" {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	if q.Get("client_id") != s.clientID {
		http.Error(w, "invalid client_id", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	redirect := func(params url.Values) {
		params.Set("state", q.Get("state"))
		target.RawQuery = params.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	}

	if q.Get("response_type") != "code" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		s.logf("auth invalid_request")
		redirect(url.Values{"error": {"invalid_request"}})
		return
	}
	if q.Get("code_challenge") != "" && q.Get("code_challenge_method") != "S256" {
		s.logf("auth unsupported challenge method")
		redirect(url.Values{"error": {"invalid_request"}})
		return
	}
	if s.user == nil || s.faults.DenyConsent {
		s.logf("auth access_denied")
		redirect(url.Values{"error": {"access_denied"}, "error_description": {"The user denied access"}})
		return
	}

	code := randomToken()
	s.codes[code] = authCode{
		clientID:      s.clientID,
		redirectURI:   redirectURI,
		nonce:         q.Get("nonce"),
		codeChallenge: q.Get("code_challenge"),
		user:          *s.user,
		expires:       time.Now().Add(5 * time.Minute),
	}
	s.logf("auth ok user=%s pkce=%t nonce=%t login_hint=%s prompt=%s", s.user.Email, q.Get("code_challenge") != "", q.Get("nonce") != "", q.Get("login_hint"), q.Get("prompt"))
	redirect(url.Values{"code": {code}})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.tokenAuthorizationCode(w, r)
	case jwtBearerGrant:
		s.tokenJWTBearer(w, r)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", r.PostForm.Get("grant_type"))
	}
}

func (s *Server) tokenAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, ok := r.BasicAuth()
	if ok {
		clientID, _ = url.QueryUnescape(clientID)
		clientSecret, _ = url.QueryUnescape(clientSecret)
	} else {
		clientID, clientSecret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if clientID != s.clientID || clientSecret != s.clientSecret {
		s.logf("token invalid_client")
		oauthError(w, http.StatusUnauthorized, "invalid_client", "The OAuth client was not found.")
		return
	}
	code := r.PostForm.Get("code")
	ac, ok := s.codes[code]
	delete(s.codes, code) // single use
	if !ok || time.Now().After(ac.expires) {
		s.logf("token invalid_grant code")
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Malformed auth code.")
		return
	}
	if r.PostForm.Get("redirect_uri") != ac.redirectURI {
		s.logf("token invalid_grant redirect_uri")
		oauthError(w, http.StatusBadRequest, "redirect_uri_mismatch", "Bad Request")
		return
	}
	pkce := "none"
	if ac.codeChallenge != "" {
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != ac.codeChallenge {
			s.logf("token invalid_grant pkce")
			oauthError(w, http.StatusBadRequest, "invalid_grant", "Invalid code verifier.")
			return
		}
		pkce = "ok"
	}

	user := ac.user
	at := randomToken()
	s.tokens[at] = accessToken{user: &user}
	resp := map[string]any{
		"access_token": at,
		"token_type":   "Bearer",
		"expires_in":   3599,
		"scope":        "openid email",
	}
	if !s.faults.NoIDToken {
		idToken, err := s.idToken(ac)
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		resp["id_token"] = idToken
	}
	s.logf("token code ok user=%s pkce=%s", user.Email, pkce)
	writeJSON(w, http.StatusOK, resp)
}

// idToken must be called with s.mu held.
func (s *Server) idToken(ac authCode) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss":   s.issuer,
		"aud":   ac.clientID,
		"azp":   ac.clientID,
		"sub":   ac.user.Sub,
		"email": ac.user.Email,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
	if ac.nonce != "" {
		claims["nonce"] = ac.nonce
	}
	if ac.user.EmailVerified != nil {
		claims["email_verified"] = ac.user.EmailVerified
	}
	if ac.user.HD != "" {
		claims["hd"] = ac.user.HD
	}
	if ac.user.ACR != "" {
		claims["acr"] = ac.user.ACR
	}
	claims["auth_time"] = now.Add(-time.Duration(ac.user.AuthTimeAgoSeconds) * time.Second).Unix()

	if s.faults.WrongIssuer {
		claims["iss"] = "https://accounts.evil.example"
	}
	if s.faults.WrongAudience {
		claims["aud"] = "someone-else.apps.googleusercontent.com"
	}
	if s.faults.Expired {
		claims["iat"] = now.Add(-2 * time.Hour).Unix()
		claims["exp"] = now.Add(-time.Hour).Unix()
	}
	if s.faults.WrongNonce {
		claims["nonce"] = "not-the-nonce"
	}
	key := s.signingKey
	if s.faults.BadSignature {
		key = s.rogueKey
	}
	return signJWT(key, s.kid, claims)
}

func signJWT(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func verifyJWT(pub *rsa.PublicKey, token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, fmt.Errorf("bad signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	claims := map[string]any{}
	return claims, json.Unmarshal(payload, &claims)
}

// tokenJWTBearer implements the service-account grant (domain-wide delegation).
func (s *Server) tokenJWTBearer(w http.ResponseWriter, r *http.Request) {
	claims, err := verifyJWT(&s.saKey.PublicKey, r.PostForm.Get("assertion"))

	s.mu.Lock()
	defer s.mu.Unlock()

	if err != nil {
		s.logf("token sa invalid assertion: %v", err)
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Invalid JWT Signature.")
		return
	}
	scope, _ := claims["scope"].(string)
	subject, _ := claims["sub"].(string)
	if iss, _ := claims["iss"].(string); iss != ServiceAccountEmail {
		s.logf("token sa wrong iss %q", iss)
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Invalid issuer.")
		return
	}
	if exp, _ := claims["exp"].(float64); time.Unix(int64(exp), 0).Before(time.Now()) {
		s.logf("token sa expired assertion")
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Invalid JWT: Token must be a short-lived token.")
		return
	}
	if subject == "" {
		s.logf("token sa no subject")
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Missing subject.")
		return
	}
	if s.faults.RejectServiceAccount || (s.faults.RejectCloudIdentityScope && strings.Contains(scope, cloudIdentityScope)) {
		s.logf("token sa rejected scope=%s", scope)
		oauthError(w, http.StatusUnauthorized, "unauthorized_client", "Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested.")
		return
	}
	at := "sa-" + randomToken()
	s.tokens[at] = accessToken{scope: scope, subject: subject}
	s.logf("token sa ok sub=%s scope=%s", subject, scope)
	writeJSON(w, http.StatusOK, map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": 3599})
}

func (s *Server) certs(w http.ResponseWriter, r *http.Request) {
	pub := s.signingKey.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": s.kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

// bearer must be called with s.mu held.
func (s *Server) bearer(r *http.Request) (accessToken, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return accessToken{}, false
	}
	at, ok := s.tokens[token]
	return at, ok
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.bearer(r)
	if !ok || at.user == nil {
		s.logf("userinfo unauthorized")
		oauthError(w, http.StatusUnauthorized, "invalid_token", "Invalid Credentials")
		return
	}
	u := at.user
	resp := map[string]any{
		"sub":     u.Sub,
		"email":   u.Email,
		"picture": "https://lh3.googleusercontent.com/a/fake",
		"locale":  "en",
	}
	if u.Name != "" {
		resp["name"] = u.Name
	}
	if u.HD != "" {
		resp["hd"] = u.HD
	}
	if u.EmailVerified != nil {
		resp["email_verified"] = u.EmailVerified
	}
	if s.faults.UserInfoSubMismatch {
		resp["sub"] = "999999999999999999999"
	}
	s.logf("userinfo ok user=%s", u.Email)
	writeJSON(w, http.StatusOK, resp)
}

// groupsFor returns the groups of the configured user if email matches.
// Must be called with s.mu held.
func (s *Server) groupsFor(email string, transitive bool) []string {
	if s.user == nil || !strings.EqualFold(s.user.Email, email) {
		return nil
	}
	if transitive && s.user.TransitiveGroups != nil {
		return s.user.TransitiveGroups
	}
	return s.user.Groups
}

func page(items []string, pageToken string) ([]string, string) {
	start, _ := strconv.Atoi(pageToken)
	if start < 0 || start > len(items) {
		start = len(items)
	}
	end := min(start+groupsPageSize, len(items))
	next := ""
	if end < len(items) {
		next = strconv.Itoa(end)
	}
	return items[start:end], next
}

func googleAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": message}})
}

func (s *Server) directoryGroups(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/admin/directory/v1/groups") {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.bearer(r)
	if !ok || !strings.Contains(at.scope, directoryScope) {
		s.logf("directory unauthorized")
		googleAPIError(w, http.StatusUnauthorized, "Request had invalid authentication credentials.")
		return
	}
	if s.faults.DirectoryError {
		s.logf("directory injected error")
		googleAPIError(w, http.StatusInternalServerError, "Internal error encountered.")
		return
	}
	q := r.URL.Query()
	var groups []string
	for _, g := range s.groupsFor(q.Get("userKey"), false) {
		if domain := q.Get("domain"); domain == "" || strings.HasSuffix(strings.ToLower(g), "@"+strings.ToLower(domain)) {
			groups = append(groups, g)
		}
	}
	items, next := page(groups, q.Get("pageToken"))
	s.logf("directory ok userKey=%s domain=%s page=%q n=%d", q.Get("userKey"), q.Get("domain"), q.Get("pageToken"), len(items))
	list := make([]map[string]string, 0, len(items))
	for _, g := range items {
		list = append(list, map[string]string{"kind": "admin#directory#group", "email": g})
	}
	resp := map[string]any{"kind": "admin#directory#groups", "groups": list}
	if next != "" {
		resp["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) cloudIdentityGroups(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/memberships:searchTransitiveGroups") {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.bearer(r)
	if !ok || !strings.Contains(at.scope, cloudIdentityScope) {
		s.logf("cloudidentity unauthorized")
		googleAPIError(w, http.StatusUnauthorized, "Request had invalid authentication credentials.")
		return
	}
	if s.faults.CloudIdentityError {
		s.logf("cloudidentity injected error")
		googleAPIError(w, http.StatusInternalServerError, "Internal error encountered.")
		return
	}
	query := r.URL.Query().Get("query")
	email := ""
	if _, rest, ok := strings.Cut(query, "member_key_id == '"); ok {
		email, _, _ = strings.Cut(rest, "'")
	}
	items, next := page(s.groupsFor(email, true), r.URL.Query().Get("pageToken"))
	s.logf("cloudidentity ok member=%s page=%q n=%d", email, r.URL.Query().Get("pageToken"), len(items))
	list := make([]map[string]any, 0, len(items))
	for _, g := range items {
		list = append(list, map[string]any{"group": "groups/" + randomToken(), "groupKey": map[string]string{"id": g}})
	}
	resp := map[string]any{"memberships": list}
	if next != "" {
		resp["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) controlUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var u *User
	if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.SetUser(u)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) controlFaults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var f Faults
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.SetFaults(f)
	writeJSON(w, http.StatusOK, f)
}
