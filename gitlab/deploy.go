package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
)

var (
	projectSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)
	numericID      = regexp.MustCompile(`^[0-9]+$`)
	domainLabel    = regexp.MustCompile(`^[A-Za-z0-9*-]+$`)
)

func deployCertificate(ctx context.Context, access accessConfig, deploy deployConfig, certPEM, keyPEM string, logger *slog.Logger) (pagesDomain, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	client, err := newAPIClient(access)
	if err != nil {
		return pagesDomain{}, err
	}
	logger.Info("updating gitlab pages domain",
		slog.String("host", access.ServerURL),
		slog.String("project", deploy.ProjectID),
		slog.String("domain", deploy.Domain),
	)
	updated, err := client.updatePagesDomain(ctx, deploy.ProjectID, deploy.Domain, certPEM, keyPEM)
	if err != nil {
		return pagesDomain{}, err
	}
	if !strings.EqualFold(updated.Domain, deploy.Domain) {
		return pagesDomain{}, fmt.Errorf("gitlab updated %q instead of %q", updated.Domain, deploy.Domain)
	}
	return updated, nil
}

func projectPath(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", errors.New("missing required field 'projectId'")
	}
	if strings.Contains(id, "%") {
		decoded, err := url.PathUnescape(id)
		if err != nil || decoded == id && strings.Contains(id, "%") {
			return "", errors.New("projectId is not a valid project id or path")
		}
		id = decoded
	}
	if strings.ContainsAny(id, " ?#\\") || strings.Contains(id, "..") {
		return "", errors.New("projectId is not a valid project id or path")
	}
	if numericID.MatchString(id) {
		return id, nil
	}
	parts := strings.Split(id, "/")
	if len(parts) < 2 {
		return "", errors.New("projectId must be a numeric id or a namespace path")
	}
	for _, part := range parts {
		if !projectSegment.MatchString(part) {
			return "", errors.New("projectId is not a valid project id or path")
		}
	}
	return url.PathEscape(id), nil
}

func domainPath(raw string) (string, error) {
	domain := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, " /?#@\\") || strings.Contains(domain, "..") {
		return "", errors.New("domain must be a GitLab Pages domain")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must be a GitLab Pages domain")
	}
	for _, label := range labels {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || !domainLabel.MatchString(label) {
			return "", errors.New("domain must be a GitLab Pages domain")
		}
	}
	return domain, nil
}

func validateMaterial(certPEM, keyPEM string) error {
	leaf, err := parseLeafCertificate(certPEM)
	if err != nil {
		return err
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return err
	}
	pub, err := publicFromPrivate(key)
	if err != nil {
		return err
	}
	if !samePublicKey(leaf.PublicKey, pub) {
		return errors.New("certificate and private key do not match")
	}
	return nil
}

func parseLeafCertificate(certPEM string) (*x509.Certificate, error) {
	rest := []byte(certPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate: %w", err)
		}
		return cert, nil
	}
	return nil, errors.New("certificate PEM is invalid")
}

func parsePrivateKey(keyPEM string) (crypto.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("private key PEM is invalid")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	default:
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %w", err)
		}
		return key, nil
	}
}

func publicFromPrivate(key crypto.PrivateKey) (crypto.PublicKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, nil
	case *ecdsa.PrivateKey:
		return &k.PublicKey, nil
	case ed25519.PrivateKey:
		return k.Public(), nil
	default:
		withPublic, ok := key.(interface{ Public() crypto.PublicKey })
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T", key)
		}
		return withPublic.Public(), nil
	}
}

func samePublicKey(a, b crypto.PublicKey) bool {
	equal, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && equal.Equal(b)
}
