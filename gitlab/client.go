package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const apiBodyLimit = 1 << 20

type pagesDomain struct {
	Domain string `json:"domain"`
	URL    string `json:"url"`
}

type statusError struct {
	Op     string
	Status int
	Detail string
}

func (e *statusError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("gitlab %s failed: HTTP %d", e.Op, e.Status)
	}
	return fmt.Sprintf("gitlab %s failed: HTTP %d: %s", e.Op, e.Status, e.Detail)
}

type apiClient struct {
	base  string
	token string
	http  *http.Client
}

func newAPIClient(access accessConfig) (*apiClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if access.insecure() {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &apiClient{
		base:  access.ServerURL,
		token: access.Token,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

type pagesUpdate struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

func (c *apiClient) updatePagesDomain(ctx context.Context, projectID, domain, certPEM, keyPEM string) (pagesDomain, error) {
	path := "/api/v4/projects/" + projectID + "/pages/domains/" + url.PathEscape(domain)
	status, body, err := c.do(ctx, http.MethodPut, path, pagesUpdate{Certificate: certPEM, Key: keyPEM})
	if err != nil {
		return pagesDomain{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return pagesDomain{}, c.fail("pages domain update", status, body, certPEM, keyPEM)
	}
	var updated pagesDomain
	if err := json.Unmarshal(body, &updated); err != nil || updated.Domain == "" {
		return pagesDomain{}, errors.New("gitlab pages update did not return a domain")
	}
	return updated, nil
}

func (c *apiClient) currentUser(ctx context.Context) (string, error) {
	status, body, err := c.do(ctx, http.MethodGet, "/api/v4/user", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", c.fail("user", status, body)
	}
	var user struct {
		ID       int    `json:"id"`
		Username string `json:"username"`
	}
	if err := json.Unmarshal(body, &user); err != nil || (user.ID == 0 && user.Username == "") {
		return "", errors.New("gitlab user profile was empty")
	}
	return user.Username, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	endpoint, err := requestURL(c.base, path)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("PRIVATE-TOKEN", c.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, apiBodyLimit))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

func (c *apiClient) fail(op string, status int, body []byte, extra ...string) error {
	secrets := append([]string{c.token}, extra...)
	return &statusError{Op: op, Status: status, Detail: responseDetail(body, secrets...)}
}

func requestURL(base, path string) (string, error) {
	endpoint, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return "", err
	}
	prefix := strings.TrimRight(endpoint.Path, "/")
	escapedPrefix := strings.TrimRight(endpoint.EscapedPath(), "/")
	endpoint.Path = prefix + decoded
	endpoint.RawPath = escapedPrefix + path
	return endpoint.String(), nil
}

func parseBaseURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil {
		return "", errors.New("serverUrl must be an HTTP or HTTPS URL without user info")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("serverUrl must not include a query or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.Path = strings.TrimSuffix(parsed.Path, "/api/v4")
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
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
