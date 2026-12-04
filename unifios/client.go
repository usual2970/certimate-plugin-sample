package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const apiBodyLimit = 1 << 20

type session struct {
	cookie string
	csrf   string
}

type userCertificate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type statusError struct {
	Op     string
	Status int
	Detail string
}

func (e *statusError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("unifi os %s failed: HTTP %d", e.Op, e.Status)
	}
	return fmt.Sprintf("unifi os %s failed: HTTP %d: %s", e.Op, e.Status, e.Detail)
}

type apiClient struct {
	base     string
	username string
	password string
	http     *http.Client
}

func newAPIClient(access accessConfig) (*apiClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if access.insecure() {
		// UniFi OS management endpoints commonly present a self-signed certificate.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &apiClient{
		base:     access.ServerURL,
		username: access.Username,
		password: access.Password,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

type loginRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Token      string `json:"token"`
	RememberMe bool   `json:"rememberMe"`
}

func (c *apiClient) login(ctx context.Context) (*session, error) {
	status, body, header, err := c.do(ctx, http.MethodPost, "/api/auth/login", loginRequest{
		Username:   c.username,
		Password:   c.password,
		RememberMe: false,
	}, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, c.fail("login", status, body)
	}
	cookie, ok := tokenCookie(header)
	if !ok {
		return nil, errors.New("unifi os login succeeded but no TOKEN cookie was returned")
	}
	csrf, err := csrfFromCookie(cookie)
	if err != nil {
		return nil, err
	}
	return &session{cookie: cookie, csrf: csrf}, nil
}

type uploadRequest struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	Cert string `json:"cert"`
}

var errDuplicateCertificate = errors.New("unifi os certificate already exists")

func (c *apiClient) createCertificate(ctx context.Context, sess *session, name, keyPEM, certPEM string) (string, error) {
	status, body, _, err := c.do(ctx, http.MethodPost, "/api/userCertificates", uploadRequest{
		Name: name,
		Key:  keyPEM,
		Cert: certPEM,
	}, sess)
	if err != nil {
		return "", err
	}
	if status == http.StatusCreated {
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
			return "", errors.New("unifi os upload did not return a certificate id")
		}
		return created.ID, nil
	}
	if status == http.StatusBadRequest && strings.Contains(string(body), "USER_CERTIFICATE_DUPLICATE") {
		return "", errDuplicateCertificate
	}
	return "", c.fail("upload", status, body, keyPEM, certPEM)
}

func (c *apiClient) listCertificates(ctx context.Context, sess *session) ([]userCertificate, error) {
	status, body, _, err := c.do(ctx, http.MethodGet, "/api/userCertificates", nil, sess)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, c.fail("list", status, body)
	}
	var certs []userCertificate
	if err := json.Unmarshal(body, &certs); err != nil {
		return nil, fmt.Errorf("unifi os certificate list is not a JSON array: %w", err)
	}
	return certs, nil
}

func (c *apiClient) activateCertificate(ctx context.Context, sess *session, id string) error {
	status, body, _, err := c.do(ctx, http.MethodPut, "/api/userCertificates/"+escapePath(id)+"/status", map[string]bool{"active": true}, sess)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return c.fail("activate", status, body)
	}
	return nil
}

func (c *apiClient) deleteCertificate(ctx context.Context, sess *session, id string) error {
	status, body, _, err := c.do(ctx, http.MethodDelete, "/api/userCertificates/"+escapePath(id), nil, sess)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return c.fail("delete", status, body)
	}
	return nil
}

func (c *apiClient) do(ctx context.Context, method, path string, payload any, sess *session) (int, []byte, http.Header, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != nil {
		req.Header.Set("Cookie", sess.cookie)
		req.Header.Set("x-csrf-token", sess.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, apiBodyLimit))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, raw, resp.Header, nil
}

func (c *apiClient) fail(op string, status int, body []byte, extra ...string) error {
	secrets := append([]string{c.password}, extra...)
	return &statusError{Op: op, Status: status, Detail: responseDetail(body, secrets...)}
}

func tokenCookie(header http.Header) (string, bool) {
	for _, line := range header.Values("Set-Cookie") {
		pair, _, _ := strings.Cut(line, ";")
		name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && strings.EqualFold(name, "TOKEN") && value != "" {
			return "TOKEN=" + value, true
		}
	}
	return "", false
}

func csrfFromCookie(cookie string) (string, error) {
	value := strings.TrimPrefix(cookie, "TOKEN=")
	parts := strings.Split(value, ".")
	if len(parts) < 2 {
		return "", errors.New("unifi os session token is not a JWT")
	}
	payload, err := decodeJWTPart(parts[1])
	if err != nil {
		return "", fmt.Errorf("unifi os session token payload: %w", err)
	}
	var claims struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.CSRFToken == "" {
		return "", errors.New("unifi os session token has no csrfToken")
	}
	return claims.CSRFToken, nil
}

func decodeJWTPart(part string) ([]byte, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(part); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.URLEncoding.DecodeString(part); err == nil {
		return decoded, nil
	}
	std := strings.NewReplacer("-", "+", "_", "/").Replace(part)
	if pad := len(std) % 4; pad != 0 {
		std += strings.Repeat("=", 4-pad)
	}
	return base64.StdEncoding.DecodeString(std)
}

func escapePath(id string) string {
	return strings.ReplaceAll(urlPathEscape(id), "+", "%20")
}

func urlPathEscape(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '~' {
			b.WriteRune(r)
			continue
		}
		encoded := []byte(string(r))
		for _, c := range encoded {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func responseDetail(body []byte, secrets ...string) string {
	text := strings.ToValidUTF8(string(body), "")
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	return trimRunes(text, 240)
}

func trimRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}
