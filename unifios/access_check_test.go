package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestCheckAccess_Passed(t *testing.T) {
	api := newFakeUniFi(t)
	srv := httptest.NewTLSServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, map[string]any{
			"serverUrl": srv.URL,
			"username":  "acme",
			"password":  "secret",
		}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusPassed || res.Items[0].Status != plugin.AccessCheckItemStatusPassed || res.Items[1].Status != plugin.AccessCheckItemStatusPassed {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckAccess_AuthRejected(t *testing.T) {
	api := newFakeUniFi(t)
	api.loginStatus = http.StatusUnauthorized
	srv := httptest.NewServer(api.handler())
	defer srv.Close()

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Username: "acme", Password: "secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonAuthRejected || res.Items[1].Status != plugin.AccessCheckItemStatusFailed {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckAccess_TLSFailure(t *testing.T) {
	api := newFakeUniFi(t)
	srv := httptest.NewTLSServer(api.handler())
	defer srv.Close()
	off := false

	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{
			ServerURL:                srv.URL,
			Username:                 "acme",
			Password:                 "secret",
			AllowInsecureConnections: &off,
		}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonTLSFailed || res.Items[0].Status != plugin.AccessCheckItemStatusFailed {
		raw, _ := json.Marshal(res)
		t.Fatalf("result = %s", raw)
	}
}

func TestCheckAccess_InvalidConfig(t *testing.T) {
	res, err := (&pluginDeployer{}).CheckAccess(context.Background(), &plugin.AccessCheckRequest{
		AccessConfigJSON: `{"serverUrl":"not a url"}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusFailed || res.ReasonCode != accessCheckReasonConfigInvalid {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckAccess_Canceled(t *testing.T) {
	api := newFakeUniFi(t)
	srv := httptest.NewServer(api.handler())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res, err := (&pluginDeployer{}).CheckAccess(ctx, &plugin.AccessCheckRequest{
		AccessConfigJSON: mustJSON(t, accessConfig{ServerURL: srv.URL, Username: "acme", Password: "secret"}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != plugin.AccessCheckStatusInconclusive || res.ReasonCode != accessCheckReasonCanceled {
		t.Fatalf("result = %+v", res)
	}
}
