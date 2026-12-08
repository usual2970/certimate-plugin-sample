package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
)

//go:embed schema
var schemaFS embed.FS

const (
	providerType      = "gitlab"
	accessType        = "gitlab"
	displayNameKey    = "plugin.gitlab.name"
	accessDisplayName = "plugin.gitlab.access.name"
	defaultGitLabURL  = "https://gitlab.com"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Token                    string `json:"token"`
	AllowInsecureConnections *bool  `json:"allowInsecureConnections"`
}

func (a accessConfig) insecure() bool {
	return a.AllowInsecureConnections != nil && *a.AllowInsecureConnections
}

type deployConfig struct {
	ProjectID string `json:"projectId"`
	Domain    string `json:"domain"`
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
		Category:             "website",
		DisplayNameKey:       displayNameKey,
		AccessDisplayNameKey: accessDisplayName,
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
	access, err := parseAccessConfig(req.AccessConfigJSON)
	if err != nil {
		return nil, err
	}
	deploy, err := parseDeployConfig(req.ExtendedConfigJSON)
	if err != nil {
		return nil, err
	}
	if err := validateMaterial(req.Deploy.CertificatePEM, req.Deploy.PrivateKeyPEM); err != nil {
		return nil, err
	}
	updated, err := deployCertificate(ctx, access, deploy, req.Deploy.CertificatePEM, req.Deploy.PrivateKeyPEM, logger)
	if err != nil {
		return nil, err
	}
	extra, err := json.Marshal(map[string]string{"domain": updated.Domain, "url": updated.URL})
	if err != nil {
		return nil, err
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: string(extra)}}, nil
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
	if strings.TrimSpace(access.ServerURL) == "" {
		access.ServerURL = defaultGitLabURL
	}
	base, err := parseServerURL(access.ServerURL)
	if err != nil {
		return accessConfig{}, err
	}
	access.ServerURL = base
	access.Token = strings.TrimSpace(access.Token)
	if access.Token == "" {
		return accessConfig{}, errors.New("missing required field 'token'")
	}
	if strings.ContainsAny(access.Token, "\r\n") {
		return accessConfig{}, errors.New("token must be a single line")
	}
	return access, nil
}

func parseDeployConfig(raw string) (deployConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return deployConfig{}, errors.New("missing deploy config")
	}
	var deploy deployConfig
	if err := json.Unmarshal([]byte(raw), &deploy); err != nil {
		return deployConfig{}, fmt.Errorf("invalid deploy config: %w", err)
	}
	project, err := projectPath(deploy.ProjectID)
	if err != nil {
		return deployConfig{}, err
	}
	domain, err := domainPath(deploy.Domain)
	if err != nil {
		return deployConfig{}, err
	}
	deploy.ProjectID = project
	deploy.Domain = domain
	return deploy, nil
}

func parseServerURL(raw string) (string, error) {
	parsed, err := parseBaseURL(raw)
	if err != nil {
		return "", err
	}
	return parsed, nil
}
