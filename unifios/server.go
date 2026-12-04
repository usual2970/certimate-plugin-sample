package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

//go:embed schema
var schemaFS embed.FS

const (
	providerType   = "unifios"
	accessType     = "unifios"
	displayNameKey = "plugin.unifios.name"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	Password                 string `json:"password"`
	AllowInsecureConnections *bool  `json:"allowInsecureConnections"`
}

func (a accessConfig) insecure() bool {
	return a.AllowInsecureConnections == nil || *a.AllowInsecureConnections
}

type pluginDeployer struct {
	plugin.NoopFinalizer
}

func (*pluginDeployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType:         providerType,
		AccessProviderType:   accessType,
		ProtocolVersion:      plugin.ProtocolVersion,
		Capability:           plugin.CapabilityDeploy,
		Category:             "other",
		DisplayNameKey:       displayNameKey,
		AccessDisplayNameKey: displayNameKey,
	}, nil
}

func (*pluginDeployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	if len(access) == 0 {
		return nil, errors.New("access schema is required")
	}
	deploy, err := plugin.LoadProviderSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemaFS)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: deploy, I18n: i18n}, nil
}

func (*pluginDeployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil {
		return nil, errors.New("deploy payload is required")
	}
	if err := parseDeployConfig(req.ExtendedConfigJSON); err != nil {
		return nil, err
	}
	access, err := parseAccessConfig(req.AccessConfigJSON)
	if err != nil {
		return nil, err
	}
	id, err := deployCertificate(ctx, access, req.Deploy.CertificatePEM, req.Deploy.PrivateKeyPEM, time.Now(), logger)
	if err != nil {
		return nil, err
	}
	extra, err := json.Marshal(map[string]string{"id": id})
	if err != nil {
		return nil, err
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: string(extra)}}, nil
}

func parseDeployConfig(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return fmt.Errorf("invalid deploy config: %w", err)
	}
	return nil
}

func parseAccessConfig(raw string) (accessConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return accessConfig{}, errors.New("missing access config")
	}
	var access accessConfig
	if err := json.Unmarshal([]byte(raw), &access); err != nil {
		return accessConfig{}, fmt.Errorf("invalid access config: %w", err)
	}
	base, err := parseServerURL(access.ServerURL)
	if err != nil {
		return accessConfig{}, err
	}
	access.ServerURL = base
	access.Username = strings.TrimSpace(access.Username)
	if access.Username == "" {
		return accessConfig{}, errors.New("missing required field 'username'")
	}
	if access.Password == "" {
		return accessConfig{}, errors.New("missing required field 'password'")
	}
	return access, nil
}

func parseServerURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil {
		return "", errors.New("serverUrl must be an HTTP or HTTPS URL without user info")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("serverUrl must not include a query or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
}
