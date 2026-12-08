package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestCheckAccess_Passed(t *testing.T) {
	api := &fakeGitLab{token: "glpat-secret", user: "acme"}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusPassed || res.Items[0].Status != plugin.AccessCheckItemStatusPassed || res.Items[1].Status != plugin.AccessCheckItemStatusPassed {
		t.Fatalf("result = %+v", res)
	}
	if api.headerToken != "glpat-secret" || api.method != http.MethodGet || api.path != "/api/v4/user" {
		t.Fatalf("request = %s %s token %q", api.method, api.path, api.headerToken)
	}
}

func TestCheckAccess_AuthRejected(t *testing.T) {
	api := &fakeGitLab{status: http.StatusUnauthorized, echoSecrets: true, token: "glpat-secret"}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonAuthRejected || res.Items[1].Status != plugin.AccessCheckItemStatusFailed {
		raw, _ := json.Marshal(res)
		t.Fatalf("result = %s", raw)
	}
	for _, line := range res.Diagnostics {
		if strings.Contains(line, "glpat-secret") {
			t.Fatalf("diagnostics leaked the token: %q", line)
		}
	}
}

func TestCheckAccess_TLSFailure(t *testing.T) {
	api := &fakeGitLab{user: "acme"}
	srv := httptest.NewTLSServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonTLSFailed || res.Items[0].Status != plugin.AccessCheckItemStatusFailed {
		raw, _ := json.Marshal(res)
		t.Fatalf("result = %s", raw)
	}
}

func TestCheckAccess_InsecureTLS(t *testing.T) {
	api := &fakeGitLab{user: "acme"}
	srv := httptest.NewTLSServer(api.handler())
	defer srv.Close()
	on := true

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret", AllowInsecureConnections: &on}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusPassed {
		raw, _ := json.Marshal(res)
		t.Fatalf("result = %s", raw)
	}
}

func TestCheckAccess_InvalidConfig(t *testing.T) {
	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: `{"serverUrl":"not a url","token":"glpat-secret"}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonConfigInvalid {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckAccess_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	res, err := (&pluginDeployer{}).CheckAccess(ctx, &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Token: "glpat-secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusInconclusive || res.ReasonCode != accessCheckReasonTimeout {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckAccess_ConnectFailed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: "http://" + addr, Token: "glpat-secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonConnectFailed {
		t.Fatalf("result = %+v", res)
	}
}
