package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestDeploy_UploadsActivatesAndDeletesPreviousEntries(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "rsa")
	api := newFakeUniFi(t)
	api.certs = []userCertificate{
		{ID: "old", Name: "example.com rsa 100"},
		{ID: "other-domain", Name: "example.com.other rsa 100"},
		{ID: "other-key", Name: "example.com ecdsa 100"},
		{ID: "manual", Name: "uploaded by hand"},
		{ID: "bare", Name: "example.com rsa"},
	}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	at := time.Unix(1_700_000_000, 0)
	id, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL,
		Username:  "acme",
		Password:  "secret",
	}, certPEM, keyPEM, at, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != "new-id" {
		t.Fatalf("id = %q", id)
	}
	if api.sawCSRF != api.csrf || api.sawCookie == "" || !strings.HasPrefix(api.sawCookie, "TOKEN=") {
		t.Fatalf("session headers cookie=%q csrf=%q", api.sawCookie, api.sawCSRF)
	}
	if len(api.created) != 1 {
		t.Fatalf("created %d certificates", len(api.created))
	}
	got := api.created[0]
	if got.Name != "example.com rsa 1700000000" || got.Key != keyPEM || got.Cert != certPEM {
		t.Fatalf("upload = %+v", got)
	}
	if strings.Join(api.deleted, ",") != "old" {
		t.Fatalf("deleted = %v", api.deleted)
	}
	if api.loginBody.Username != "acme" || api.loginBody.Password != "secret" || api.loginBody.Token != "" || api.loginBody.RememberMe {
		t.Fatalf("login body = %+v", api.loginBody)
	}
}

func TestDeploy_ReusesDuplicateFingerprint(t *testing.T) {
	certPEM, keyPEM, fingerprint := issueCert(t, "example.com", "rsa")
	api := newFakeUniFi(t)
	api.duplicate = true
	api.certs = []userCertificate{
		{ID: "existing", Name: "earlier upload", Fingerprint: strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))},
		{ID: "old", Name: "example.com rsa 100"},
	}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	id, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: "secret",
	}, certPEM, keyPEM, time.Unix(1_700_000_000, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != "existing" {
		t.Fatalf("id = %q", id)
	}
	if strings.Join(api.deleted, ",") != "old" {
		t.Fatalf("deleted = %v", api.deleted)
	}
	if api.activated != "existing" {
		t.Fatalf("activated = %q", api.activated)
	}
}

func TestDeploy_ActivationFailureDoesNotDelete(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "rsa")
	api := newFakeUniFi(t)
	api.activateStatus = http.StatusConflict
	api.certs = []userCertificate{{ID: "old", Name: "example.com rsa 100"}}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: "secret",
	}, certPEM, keyPEM, time.Unix(1_700_000_000, 0), nil)
	if err == nil {
		t.Fatal("expected activate error")
	}
	if len(api.deleted) != 0 {
		t.Fatalf("deleted = %v", api.deleted)
	}
}

func TestDeploy_CleanupFailureStillSucceeds(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "ecdsa")
	api := newFakeUniFi(t)
	api.deleteStatus = map[string]int{"old": http.StatusInternalServerError}
	api.certs = []userCertificate{{ID: "old", Name: "example.com ecdsa 100"}}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	id, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: "secret",
	}, certPEM, keyPEM, time.Unix(1_700_000_000, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != "new-id" {
		t.Fatalf("id = %q", id)
	}
	if api.created[0].Name != "example.com ecdsa 1700000000" {
		t.Fatalf("name = %q", api.created[0].Name)
	}
}

func TestDeploy_ListFailureAfterActivationStillSucceeds(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "rsa")
	api := newFakeUniFi(t)
	api.listStatus = http.StatusBadGateway
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	id, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: "secret",
	}, certPEM, keyPEM, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != "new-id" {
		t.Fatalf("id = %q", id)
	}
}

func TestDeploy_DoesNotLeakSecrets(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "rsa")
	const password = "super-secret-password"
	api := newFakeUniFi(t)
	api.loginStatus = http.StatusUnauthorized
	api.echoPassword = true
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: password,
	}, certPEM, keyPEM, time.Now(), nil)
	if err == nil {
		t.Fatal("expected login error")
	}
	if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), keyPEM) {
		t.Fatalf("error leaked a secret: %v", err)
	}

	api.loginStatus = 0
	api.uploadStatus = http.StatusInternalServerError
	_, err = deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: password,
	}, certPEM, keyPEM, time.Now(), nil)
	if err == nil || strings.Contains(err.Error(), password) || strings.Contains(err.Error(), keyPEM) || strings.Contains(err.Error(), certPEM) {
		t.Fatalf("upload error = %v", err)
	}
}

func TestDeploy_UsesDNSNameWhenCommonNameIsEmpty(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "", "rsa")
	api := newFakeUniFi(t)
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	_, err := deployCertificate(context.Background(), accessConfig{
		ServerURL: srv.URL, Username: "acme", Password: "secret",
	}, certPEM, keyPEM, time.Unix(1_700_000_000, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	if api.created[0].Name != "san.example.com rsa 1700000000" {
		t.Fatalf("name = %q", api.created[0].Name)
	}
}

func TestProcess_ReturnsCertificateID(t *testing.T) {
	certPEM, keyPEM, _ := issueCert(t, "example.com", "rsa")
	api := newFakeUniFi(t)
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).Process(context.Background(), &plugin.Request{
		Capability:       plugin.CapabilityDeploy,
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Username: "acme", Password: "secret"}),
		Deploy:           &plugin.DeployPayload{CertificatePEM: certPEM, PrivateKeyPEM: keyPEM},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.Deploy == nil || res.Deploy.ExtendedDataJSON != `{"id":"new-id"}` {
		t.Fatalf("result = %+v", res)
	}
}

func TestPrivateKeyType_RejectsEd25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if _, err := privateKeyType(keyPEM); err == nil {
		t.Fatal("expected unsupported key type")
	}
}

func TestParseAccessConfig(t *testing.T) {
	if _, err := parseAccessConfig(`{"serverUrl":"https://localhost:11443","username":"acme"}`); err == nil {
		t.Fatal("expected missing password")
	}
	if _, err := parseAccessConfig(`{"serverUrl":"https://user:pass@localhost","username":"acme","password":"x"}`); err == nil {
		t.Fatal("expected user info to be rejected")
	}
	access, err := parseAccessConfig(`{"serverUrl":"https://localhost:11443/","username":" acme ","password":"x"}`)
	if err != nil {
		t.Fatal(err)
	}
	if access.ServerURL != "https://localhost:11443" || access.Username != "acme" || !access.insecure() {
		t.Fatalf("access = %+v", access)
	}
	off := false
	access.AllowInsecureConnections = &off
	if access.insecure() {
		t.Fatal("expected verification to stay enabled")
	}
}

func TestMetadataAndSchema(t *testing.T) {
	d := &pluginDeployer{}
	meta, err := d.GetMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := plugin.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	if manifest.ProviderType != providerType || manifest.AccessProviderType != accessType ||
		manifest.Capability != plugin.CapabilityDeploy || manifest.ProtocolVersion != plugin.ProtocolVersion ||
		manifest.Category != meta.Category || manifest.DisplayNameKey != meta.DisplayNameKey ||
		manifest.Binary != "unifios.exe" || manifest.Version != "0.1.0" {
		t.Fatalf("manifest = %+v metadata = %+v", manifest, meta)
	}

	cs, err := d.GetConfigSchema(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		SchemaVersion string `json:"schemaVersion"`
		Provider      string `json:"provider"`
		Category      string `json:"category"`
	}
	if err := json.Unmarshal(cs.ProviderSchemaJSON, &env); err != nil {
		t.Fatal(err)
	}
	if env.SchemaVersion != "form/v1" || env.Provider != providerType || env.Category != "deploy" {
		t.Fatalf("deploy schema = %+v", env)
	}
	zh := cs.I18n["zh"]
	en := cs.I18n["en"]
	if len(zh) == 0 || len(zh) != len(en) {
		t.Fatalf("locale sizes zh=%d en=%d", len(zh), len(en))
	}
	for key, value := range zh {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(en[key]) == "" {
			t.Errorf("missing translation %s", key)
		}
	}
	for _, key := range []string{"plugin.unifios.name", "plugin.unifios.description", "plugin.unifios.deploy.notice"} {
		if zh[key] == "" || en[key] == "" {
			t.Errorf("missing %s", key)
		}
	}
}

func issueCert(t *testing.T, cn, kind string) (certPEM, keyPEM, fingerprint string) {
	t.Helper()
	var signer crypto.Signer
	switch kind {
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	default:
		t.Fatalf("unknown key type %s", kind)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"san.example.com"},
	}
	if cn != "" {
		tmpl.Subject = pkix.Name{CommonName: cn}
		tmpl.DNSNames = []string{cn}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, formatFingerprint(sha1.Sum(leaf.Raw))
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type fakeUniFi struct {
	t              *testing.T
	csrf           string
	mu             sync.Mutex
	certs          []userCertificate
	loginStatus    int
	uploadStatus   int
	activateStatus int
	listStatus     int
	deleteStatus   map[string]int
	echoPassword   bool
	duplicate      bool
	created        []uploadRequest
	deleted        []string
	activated      string
	loginBody      loginRequest
	sawCookie      string
	sawCSRF        string
}

func newFakeUniFi(t *testing.T) *fakeUniFi {
	t.Helper()
	return &fakeUniFi{t: t, csrf: "csrf-test"}
}

func (f *fakeUniFi) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", f.login)
	mux.HandleFunc("GET /api/userCertificates", f.list)
	mux.HandleFunc("POST /api/userCertificates", f.create)
	mux.HandleFunc("PUT /api/userCertificates/{id}/status", f.activate)
	mux.HandleFunc("DELETE /api/userCertificates/{id}", f.delete)
	return mux
}

func (f *fakeUniFi) login(w http.ResponseWriter, r *http.Request) {
	var body loginRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.loginBody = body
	status := f.loginStatus
	echo := f.echoPassword
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if status != http.StatusOK {
		msg := "invalid credentials"
		if echo {
			msg = body.Password
		}
		http.Error(w, msg, status)
		return
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"csrfToken":"` + f.csrf + `"}`))
	http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: header + "." + payload + ".sig", Path: "/"})
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{}`))
}

func (f *fakeUniFi) authorize(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie("TOKEN")
	csrf := r.Header.Get("x-csrf-token")
	if err != nil || cookie.Value == "" || csrf != f.csrf {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	f.mu.Lock()
	f.sawCookie = "TOKEN=" + cookie.Value
	f.sawCSRF = csrf
	f.mu.Unlock()
	return true
}

func (f *fakeUniFi) list(w http.ResponseWriter, r *http.Request) {
	if !f.authorize(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listStatus != 0 {
		http.Error(w, "list failed", f.listStatus)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(f.certs); err != nil {
		f.t.Errorf("encode list: %v", err)
	}
}

func (f *fakeUniFi) create(w http.ResponseWriter, r *http.Request) {
	if !f.authorize(w, r) {
		return
	}
	var body uploadRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, body)
	if f.uploadStatus != 0 {
		msg := body.Key + body.Cert + f.loginBody.Password
		http.Error(w, msg, f.uploadStatus)
		return
	}
	if f.duplicate {
		http.Error(w, `{"code":"USER_CERTIFICATE_DUPLICATE"}`, http.StatusBadRequest)
		return
	}
	leaf, err := parseLeafCertificate(body.Cert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.certs = append(f.certs, userCertificate{
		ID: "new-id", Name: body.Name, Fingerprint: formatFingerprint(sha1.Sum(leaf.Raw)),
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"id":"new-id"}`))
}

func (f *fakeUniFi) activate(w http.ResponseWriter, r *http.Request) {
	if !f.authorize(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.activateStatus != 0 {
		http.Error(w, "activate failed", f.activateStatus)
		return
	}
	f.activated = r.PathValue("id")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"active":true}`))
}

func (f *fakeUniFi) delete(w http.ResponseWriter, r *http.Request) {
	if !f.authorize(w, r) {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, id)
	if status := f.deleteStatus[id]; status != 0 {
		http.Error(w, "delete failed", status)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
