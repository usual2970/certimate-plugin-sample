package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"

	"github.com/certimate-go/certimate/pkg/plugin"
)

const (
	accessCheckItemConnect = "connect"
	accessCheckItemAuth    = "auth"
)

const (
	accessCheckReasonConfigInvalid = "config_invalid"
	accessCheckReasonConnectFailed = "connect_failed"
	accessCheckReasonTLSFailed     = "tls_failed"
	accessCheckReasonAuthRejected  = "auth_rejected"
	accessCheckReasonRemoteError   = "remote_error"
	accessCheckReasonTimeout       = "timeout"
	accessCheckReasonCanceled      = "canceled"
)

type accessCheckOutcome struct {
	status      string
	reasonCode  string
	connect     string
	auth        string
	diagnostics []string
}

func (o accessCheckOutcome) toResult() *plugin.AccessCheckResult {
	return &plugin.AccessCheckResult{
		Status:     o.status,
		ReasonCode: o.reasonCode,
		Items: []plugin.AccessCheckItem{
			{ID: accessCheckItemConnect, Status: o.connect},
			{ID: accessCheckItemAuth, Status: o.auth},
		},
		Diagnostics: o.diagnostics,
	}
}

func (*pluginDeployer) CheckAccess(ctx context.Context, req *plugin.AccessCheckRequest, logger *slog.Logger) (*plugin.AccessCheckResult, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if req == nil {
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonConfigInvalid,
			connect:     plugin.AccessCheckItemStatusSkipped,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{"missing access config"},
		}.toResult(), nil
	}
	access, err := parseAccessConfig(req.AccessConfigJSON)
	if err != nil {
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonConfigInvalid,
			connect:     plugin.AccessCheckItemStatusSkipped,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{err.Error()},
		}.toResult(), nil
	}
	return checkAccess(ctx, access, logger), nil
}

func checkAccess(ctx context.Context, access accessConfig, logger *slog.Logger) *plugin.AccessCheckResult {
	client, err := newAPIClient(access)
	if err != nil {
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonConfigInvalid,
			connect:     plugin.AccessCheckItemStatusSkipped,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{err.Error()},
		}.toResult()
	}
	sess, err := client.login(ctx)
	if err != nil {
		return accessCheckLoginOutcome(err).toResult()
	}
	if _, err := client.listCertificates(ctx, sess); err != nil {
		return accessCheckListOutcome(err).toResult()
	}
	logger.Debug("unifi os access check passed", slog.String("host", access.ServerURL))
	return accessCheckOutcome{
		status:  plugin.AccessCheckStatusPassed,
		connect: plugin.AccessCheckItemStatusPassed,
		auth:    plugin.AccessCheckItemStatusPassed,
		diagnostics: []string{
			fmt.Sprintf("connected to UniFi OS at %s", access.ServerURL),
			"listed certificates with the management session",
		},
	}.toResult()
}

func accessCheckLoginOutcome(err error) accessCheckOutcome {
	if outcome, ok := accessCheckTransportOutcome(err); ok {
		return outcome
	}
	var status *statusError
	if errors.As(err, &status) && (status.Status == http.StatusBadRequest || status.Status == http.StatusUnauthorized || status.Status == http.StatusForbidden) {
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonAuthRejected,
			connect:     plugin.AccessCheckItemStatusPassed,
			auth:        plugin.AccessCheckItemStatusFailed,
			diagnostics: []string{fmt.Sprintf("UniFi OS rejected the login (HTTP %d)", status.Status)},
		}
	}
	return accessCheckOutcome{
		status:      plugin.AccessCheckStatusInconclusive,
		reasonCode:  accessCheckReasonRemoteError,
		connect:     plugin.AccessCheckItemStatusPassed,
		auth:        plugin.AccessCheckItemStatusSkipped,
		diagnostics: []string{"UniFi OS login did not return a usable session"},
	}
}

func accessCheckListOutcome(err error) accessCheckOutcome {
	if outcome, ok := accessCheckTransportOutcome(err); ok {
		outcome.connect = plugin.AccessCheckItemStatusPassed
		return outcome
	}
	var status *statusError
	if errors.As(err, &status) && (status.Status == http.StatusUnauthorized || status.Status == http.StatusForbidden) {
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonAuthRejected,
			connect:     plugin.AccessCheckItemStatusPassed,
			auth:        plugin.AccessCheckItemStatusFailed,
			diagnostics: []string{fmt.Sprintf("UniFi OS rejected the certificate list (HTTP %d)", status.Status)},
		}
	}
	return accessCheckOutcome{
		status:      plugin.AccessCheckStatusInconclusive,
		reasonCode:  accessCheckReasonRemoteError,
		connect:     plugin.AccessCheckItemStatusPassed,
		auth:        plugin.AccessCheckItemStatusPassed,
		diagnostics: []string{"UniFi OS accepted the login but the certificate list failed"},
	}
}

func accessCheckTransportOutcome(err error) (accessCheckOutcome, bool) {
	switch {
	case errors.Is(err, context.Canceled):
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusInconclusive,
			reasonCode:  accessCheckReasonCanceled,
			connect:     plugin.AccessCheckItemStatusSkipped,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{"the access check was canceled before a verdict"},
		}, true
	case isTimeoutError(err):
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusInconclusive,
			reasonCode:  accessCheckReasonTimeout,
			connect:     plugin.AccessCheckItemStatusSkipped,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{"the request to UniFi OS timed out"},
		}, true
	case isTLSError(err):
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonTLSFailed,
			connect:     plugin.AccessCheckItemStatusFailed,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{"the TLS handshake with UniFi OS failed"},
		}, true
	case isConnectError(err):
		return accessCheckOutcome{
			status:      plugin.AccessCheckStatusFailed,
			reasonCode:  accessCheckReasonConnectFailed,
			connect:     plugin.AccessCheckItemStatusFailed,
			auth:        plugin.AccessCheckItemStatusSkipped,
			diagnostics: []string{"could not reach UniFi OS"},
		}, true
	default:
		return accessCheckOutcome{}, false
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isTLSError(err error) bool {
	var certVerifyErr *tls.CertificateVerificationError
	var recordHeaderErr tls.RecordHeaderError
	var unknownAuthorityErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &recordHeaderErr) ||
		errors.As(err, &unknownAuthorityErr) ||
		errors.As(err, &hostnameErr)
}

func isConnectError(err error) bool {
	var urlErr *url.Error
	var opErr *net.OpError
	return errors.As(err, &urlErr) || errors.As(err, &opErr)
}
