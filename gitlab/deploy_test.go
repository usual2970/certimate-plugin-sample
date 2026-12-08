package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestDeploy_UpdatesPagesDomain(t *testing.T) {
	certPEM, keyPEM := issueCert(t, "www.example.com")
	chain := certPEM + certPEM
	api := &fakeGitLab{token: "glpat-secret", user: "acme"}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	result, err := (&pluginDeployer{}).Process(context.Background(), &plugin.Request{
		AccessConfigJSON:   mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
		ExtendedConfigJSON: mustJSON(t, deployConfig{ProjectID: "group/sub/proj", Domain: "www.example.com"}),
		Deploy:             &plugin.DeployPayload{CertificatePEM: chain, PrivateKeyPEM: keyPEM},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if api.method != http.MethodPut || api.path != "/api/v4/projects/group%2Fsub%2Fproj/pages/domains/www.example.com" {
		t.Fatalf("request = %s %s", api.method, api.path)
	}
	if api.headerToken != "glpat-secret" || strings.Contains(api.path, "glpat-secret") {
		t.Fatalf("token was not sent only as PRIVATE-TOKEN: header %q path %q", api.headerToken, api.path)
	}
	if api.cert != chain || api.key != keyPEM {
		t.Fatal("gitlab did not receive the original chain and key")
	}
	var extra map[string]string
	if err := json.Unmarshal([]byte(result.Deploy.ExtendedDataJSON), &extra); err != nil {
		t.Fatal(err)
	}
	if extra["domain"] != "www.example.com" || extra["url"] != "https://www.example.com" {
		t.Fatalf("result = %+v", extra)
	}
}

func TestDeploy_RedactsSecretsFromAPIErrors(t *testing.T) {
	certPEM, keyPEM := issueCert(t, "www.example.com")
	api := &fakeGitLab{token: "glpat-secret", status: http.StatusBadRequest, echoSecrets: true}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := (&pluginDeployer{}).Process(context.Background(), &plugin.Request{
		AccessConfigJSON:   mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
		ExtendedConfigJSON: mustJSON(t, deployConfig{ProjectID: "42", Domain: "www.example.com"}),
		Deploy:             &plugin.DeployPayload{CertificatePEM: certPEM, PrivateKeyPEM: keyPEM},
	}, nil)
	if err == nil {
		t.Fatal("expected update error")
	}
	if strings.Contains(err.Error(), "glpat-secret") || strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "BEGIN CERTIFICATE") {
		t.Fatalf("error leaked material: %s", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error = %s", err)
	}
}

func TestDeploy_KeyMismatchDoesNotCallGitLab(t *testing.T) {
	certPEM, _ := issueCert(t, "www.example.com")
	_, otherKey := issueCert(t, "other.example.com")
	api := &fakeGitLab{token: "glpat-secret"}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := (&pluginDeployer{}).Process(context.Background(), &plugin.Request{
		AccessConfigJSON:   mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
		ExtendedConfigJSON: mustJSON(t, deployConfig{ProjectID: "42", Domain: "www.example.com"}),
		Deploy:             &plugin.DeployPayload{CertificatePEM: certPEM, PrivateKeyPEM: otherKey},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("error = %v", err)
	}
	if api.requests != 0 {
		t.Fatalf("requests = %d", api.requests)
	}
}

func TestDeploy_RejectsDifferentDomain(t *testing.T) {
	certPEM, keyPEM := issueCert(t, "www.example.com")
	api := &fakeGitLab{token: "glpat-secret", domain: "other.example.com"}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := (&pluginDeployer{}).Process(context.Background(), &plugin.Request{
		AccessConfigJSON:   mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
		ExtendedConfigJSON: mustJSON(t, deployConfig{ProjectID: "42", Domain: "www.example.com"}),
		Deploy:             &plugin.DeployPayload{CertificatePEM: certPEM, PrivateKeyPEM: keyPEM},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error = %v", err)
	}
}

func TestParseAccess_DefaultsAndStripsAPIPath(t *testing.T) {
	access, err := parseAccessConfig(`{"token":"glpat-secret","serverUrl":"https://gitlab.example.com/api/v4/"}`)
	if err != nil {
		t.Fatal(err)
	}
	if access.ServerURL != "https://gitlab.example.com" || access.insecure() {
		t.Fatalf("access = %+v", access)
	}
	access, err = parseAccessConfig(`{"token":"glpat-secret"}`)
	if err != nil {
		t.Fatal(err)
	}
	if access.ServerURL != defaultGitLabURL {
		t.Fatalf("server = %s", access.ServerURL)
	}
	if _, err := parseAccessConfig(`{"token":"line1\nline2"}`); err == nil {
		t.Fatal("expected token rejection")
	}
}

func TestProjectAndDomainPaths(t *testing.T) {
	project, err := projectPath("group%2Fsub%2Fproj")
	if err != nil || project != "group%2Fsub%2Fproj" {
		t.Fatalf("project = %q %v", project, err)
	}
	if _, err := projectPath("not a project"); err == nil {
		t.Fatal("expected invalid project")
	}
	domain, err := domainPath("www.example.com.")
	if err != nil || domain != "www.example.com" {
		t.Fatalf("domain = %q %v", domain, err)
	}
	if _, err := domainPath("localhost"); err == nil {
		t.Fatal("expected invalid domain")
	}
}

func TestMetadataAndSchema(t *testing.T) {
	meta, err := (&pluginDeployer{}).GetMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if meta.ProviderType != providerType || meta.AccessProviderType != accessType || meta.Capability != plugin.CapabilityDeploy || meta.ProtocolVersion != plugin.ProtocolVersion || meta.Category != "website" {
		t.Fatalf("metadata = %+v", meta)
	}
	schema, err := (&pluginDeployer{}).GetConfigSchema(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(schema.AccessSchemaJSON) == 0 || len(schema.ProviderSchemaJSON) == 0 {
		t.Fatal("schema is incomplete")
	}
	if schema.I18n["en"][displayNameKey] == "" || schema.I18n["zh"][displayNameKey] == "" || schema.I18n["en"]["plugin.gitlab.description"] == "" {
		t.Fatal("translations are incomplete")
	}
}

type fakeGitLab struct {
	token       string
	user        string
	domain      string
	status      int
	echoSecrets bool
	requests    int
	method      string
	path        string
	headerToken string
	cert        string
	key         string
}

func (f *fakeGitLab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests++
		f.method = r.Method
		f.path = r.URL.EscapedPath()
		f.headerToken = r.Header.Get("PRIVATE-TOKEN")
		var body pagesUpdate
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		f.cert = body.Certificate
		f.key = body.Key
		if f.status != 0 {
			w.WriteHeader(f.status)
			if f.echoSecrets {
				_, _ = w.Write([]byte(r.Header.Get("PRIVATE-TOKEN") + body.Key + body.Certificate))
			}
			return
		}
		if r.URL.Path == "/api/v4/user" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "username": f.user})
			return
		}
		domain := f.domain
		if domain == "" {
			domain = strings.TrimPrefix(r.URL.Path, "/api/v4/projects/")
			if _, after, ok := strings.Cut(domain, "/pages/domains/"); ok {
				domain = after
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pagesDomain{Domain: domain, URL: "https://" + domain})
	})
}

func issueCert(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
