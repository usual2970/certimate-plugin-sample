package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

func deployCertificate(ctx context.Context, access accessConfig, certPEM, keyPEM string, at time.Time, logger *slog.Logger) (string, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	domain, keyType, fingerprint, err := certificateIdentity(certPEM, keyPEM)
	if err != nil {
		return "", err
	}
	client, err := newAPIClient(access)
	if err != nil {
		return "", err
	}
	sess, err := client.login(ctx)
	if err != nil {
		return "", err
	}

	name := fmt.Sprintf("%s %s %d", domain, keyType, at.Unix())
	logger.Info("uploading certificate to unifi os", slog.String("host", access.ServerURL), slog.String("name", name))
	id, err := client.createCertificate(ctx, sess, name, keyPEM, certPEM)
	if errors.Is(err, errDuplicateCertificate) {
		id, err = findCertificateByFingerprint(ctx, client, sess, fingerprint)
		if err != nil {
			return "", err
		}
		logger.Info("reusing existing unifi os certificate", slog.String("id", id))
	} else if err != nil {
		return "", err
	}

	logger.Info("activating unifi os certificate", slog.String("id", id))
	if err := client.activateCertificate(ctx, sess, id); err != nil {
		return "", err
	}

	// Activation already switches the live certificate. A cleanup failure
	// leaves that certificate in place, so the deploy still succeeds.
	if err := removePreviousCertificates(ctx, client, sess, id, domain, keyType, logger); err != nil {
		logger.Warn("failed to list previous unifi os certificates", slog.String("error", err.Error()))
	}
	return id, nil
}

func findCertificateByFingerprint(ctx context.Context, client *apiClient, sess *session, fingerprint string) (string, error) {
	certs, err := client.listCertificates(ctx, sess)
	if err != nil {
		return "", err
	}
	want := normalizeFingerprint(fingerprint)
	for _, cert := range certs {
		if cert.ID != "" && normalizeFingerprint(cert.Fingerprint) == want {
			return cert.ID, nil
		}
	}
	return "", errors.New("unifi os reported a duplicate certificate, but no entry matched its fingerprint")
}

func removePreviousCertificates(ctx context.Context, client *apiClient, sess *session, keepID, domain, keyType string, logger *slog.Logger) error {
	certs, err := client.listCertificates(ctx, sess)
	if err != nil {
		return err
	}
	prefix := domain + " " + keyType + " "
	for _, cert := range certs {
		if cert.ID == "" || cert.ID == keepID || !strings.HasPrefix(cert.Name, prefix) {
			continue
		}
		logger.Info("removing previous unifi os certificate", slog.String("id", cert.ID))
		if err := client.deleteCertificate(ctx, sess, cert.ID); err != nil {
			logger.Warn("failed to delete previous unifi os certificate", slog.String("id", cert.ID), slog.String("error", err.Error()))
		}
	}
	return nil
}

func certificateIdentity(certPEM, keyPEM string) (domain, keyType, fingerprint string, err error) {
	leaf, err := parseLeafCertificate(certPEM)
	if err != nil {
		return "", "", "", err
	}
	domain, err = certificateDomain(leaf)
	if err != nil {
		return "", "", "", err
	}
	keyType, err = privateKeyType(keyPEM)
	if err != nil {
		return "", "", "", err
	}
	return domain, keyType, formatFingerprint(sha1.Sum(leaf.Raw)), nil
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

func certificateDomain(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("certificate is missing")
	}
	if name := strings.TrimSpace(cert.Subject.CommonName); name != "" {
		return name, nil
	}
	for _, name := range cert.DNSNames {
		if name = strings.TrimSpace(name); name != "" {
			return name, nil
		}
	}
	return "", errors.New("certificate has no common name or DNS name")
}

func privateKeyType(keyPEM string) (string, error) {
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return "", err
	}
	switch key.(type) {
	case *rsa.PrivateKey:
		return "rsa", nil
	case *ecdsa.PrivateKey:
		return "ecdsa", nil
	default:
		return "", fmt.Errorf("unsupported private key type %T", key)
	}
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

func formatFingerprint(sum [sha1.Size]byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func normalizeFingerprint(value string) string {
	return strings.ToUpper(strings.ReplaceAll(value, ":", ""))
}
