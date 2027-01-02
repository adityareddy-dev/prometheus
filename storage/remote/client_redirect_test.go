// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package remote

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	config_util "github.com/prometheus/common/config"
	"github.com/prometheus/common/model"
	"github.com/prometheus/sigv4"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/storage/remote/azuread"
	"github.com/prometheus/prometheus/storage/remote/googleiam"
)

// TestClientRedirectCredentials checks that custom headers and credentials are
// kept on redirects within the configured host and dropped on other hosts.
func TestClientRedirectCredentials(t *testing.T) {
	// Serves the Google OAuth 2.0 and the Azure App Service identity endpoints.
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"cloud-token","token_type":"Bearer","expires_in":3600,"expires_on":"%d","resource":"r"}`,
			time.Now().Add(24*time.Hour).Unix())
	}))
	defer tokenServer.Close()
	t.Setenv("IDENTITY_ENDPOINT", tokenServer.URL)
	t.Setenv("IDENTITY_HEADER", "identity-header")

	for _, tc := range []struct {
		name   string
		conf   ClientConfig
		read   bool
		header string
		prefix string
	}{
		{
			name:   "write headers",
			conf:   ClientConfig{Headers: map[string]string{"X-Api-Key": "key"}},
			header: "X-Api-Key",
			prefix: "key",
		},
		{
			name:   "read headers",
			conf:   ClientConfig{Headers: map[string]string{"X-Api-Key": "key"}},
			read:   true,
			header: "X-Api-Key",
			prefix: "key",
		},
		{
			name:   "azuread",
			conf:   ClientConfig{AzureADConfig: &azuread.AzureADConfig{Cloud: azuread.AzurePublic, ManagedIdentity: &azuread.ManagedIdentityConfig{}}},
			header: "Authorization",
			prefix: "Bearer cloud-token",
		},
		{
			name:   "google_iam",
			conf:   ClientConfig{GoogleIAMConfig: &googleiam.Config{CredentialsFile: writeGoogleCredentials(t, tokenServer.URL)}},
			header: "Authorization",
			prefix: "Bearer cloud-token",
		},
		{
			name:   "sigv4",
			conf:   ClientConfig{SigV4Config: &sigv4.SigV4Config{Region: "us-east-1", AccessKey: "id", SecretKey: "secret"}},
			header: "Authorization",
			prefix: "AWS4-HMAC-SHA256 ",
		},
	} {
		for _, redirect := range []struct {
			name string
			host string
			kept bool
		}{
			{name: "same host", host: "127.0.0.1", kept: true},
			{name: "other host", host: "localhost", kept: false},
		} {
			t.Run(tc.name+"/"+redirect.name, func(t *testing.T) {
				var got []string
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got = append(got, r.Header.Get(tc.header))
					w.WriteHeader(http.StatusNoContent)
				}))
				defer target.Close()
				location := strings.Replace(target.URL, "127.0.0.1", redirect.host, 1)
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got = append(got, r.Header.Get(tc.header))
					http.Redirect(w, r, location, http.StatusTemporaryRedirect)
				}))
				defer origin.Close()

				u, err := url.Parse(origin.URL)
				require.NoError(t, err)
				conf := tc.conf
				conf.URL = &config_util.URL{URL: u}
				conf.Timeout = model.Duration(10 * time.Second)
				conf.HTTPClientConfig = config_util.DefaultHTTPClientConfig

				if tc.read {
					c, err := NewReadClient("test", &conf)
					require.NoError(t, err)
					// The target does not speak the remote read protocol.
					_, err = c.Read(t.Context(), &prompb.Query{}, false)
					require.Error(t, err)
				} else {
					c, err := NewWriteClient("test", &conf)
					require.NoError(t, err)
					_, err = c.Store(t.Context(), []byte("payload"), 0)
					require.NoError(t, err)
				}

				require.Len(t, got, 2)
				require.True(t, strings.HasPrefix(got[0], tc.prefix), "configured endpoint got %q", got[0])
				if redirect.kept {
					require.True(t, strings.HasPrefix(got[1], tc.prefix), "redirect target got %q", got[1])
				} else {
					require.Empty(t, got[1])
				}
			})
		}
	}
}

func TestIsCrossHostRedirect(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hops     []string
		expected bool
	}{
		{name: "no redirect", hops: []string{"http://example.com"}},
		{name: "same host, other port and case", hops: []string{"http://example.com", "https://EXAMPLE.com:8443"}},
		{name: "subdomain", hops: []string{"http://example.com", "http://eu.example.com"}},
		{name: "parent domain", hops: []string{"http://eu.example.com", "http://example.com"}, expected: true},
		{name: "suffix without a dot", hops: []string{"http://example.com", "http://badexample.com"}, expected: true},
		{name: "other host", hops: []string{"http://example.com", "http://example.org"}, expected: true},
		{name: "back to the original host", hops: []string{"http://example.com", "http://example.org", "http://example.com"}, expected: true},
		{name: "IPv6 zone that looks like a subdomain", hops: []string{"http://example.com", "http://[::1%25.example.com]"}, expected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			for _, hop := range tc.hops {
				next, err := http.NewRequest(http.MethodPost, hop, http.NoBody)
				require.NoError(t, err)
				if req != nil {
					next.Response = &http.Response{Request: req}
				}
				req = next
			}
			require.Equal(t, tc.expected, isCrossHostRedirect(req))
		})
	}
}

// writeGoogleCredentials writes a service account file that gets its tokens from tokenURI.
func writeGoogleCredentials(t *testing.T, tokenURI string) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	b, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "test",
		"private_key_id": "test",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "test@test.iam.gserviceaccount.com",
		"token_uri":      tokenURI,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	return path
}
