package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhook_DeliverSyncAndVerifySignature(t *testing.T) {
	secret := "whsec_test_super_secret_key_123456"

	var receivedBody []byte
	var receivedHeaders http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		receivedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	d, err := NewDispatcher(srv.URL+"/hooks", secret, true)
	if err != nil {
		t.Fatalf("NewDispatcher falló inesperadamente: %v", err)
	}
	defer d.Close()

	env := newEnvelope(EventUserCreated, "admin@peak.local", map[string]interface{}{
		"user_id": uint(42),
		"email":   "nuevo@peak.local",
		"app_id":  "portal-app",
	})

	if err := d.DeliverSync(context.Background(), env); err != nil {
		t.Fatalf("DeliverSync falló: %v", err)
	}

	if got := receivedHeaders.Get(HeaderEvent); got != EventUserCreated {
		t.Errorf("X-PeakAuth-Event esperado %q, obtenido %q", EventUserCreated, got)
	}
	ts := receivedHeaders.Get(HeaderTimestamp)
	sig := receivedHeaders.Get(HeaderSignature)
	if !VerifySignature(secret, ts, sig, receivedBody) {
		t.Fatalf("VerifySignature rechazó una firma legítima (ts=%q sig=%q)", ts, sig)
	}

	// Alterar el body o el secreto debe invalidar la firma
	if VerifySignature(secret, ts, sig, append(receivedBody, ' ')) {
		t.Fatalf("VerifySignature aceptó un payload alterado")
	}
	if VerifySignature("wrong-secret", ts, sig, receivedBody) {
		t.Fatalf("VerifySignature aceptó un secreto incorrecto")
	}

	var decoded Envelope
	if err := json.Unmarshal(receivedBody, &decoded); err != nil {
		t.Fatalf("payload JSON inválido: %v", err)
	}
	if decoded.Event != EventUserCreated || decoded.Actor != "admin@peak.local" {
		t.Errorf("envelope decodificado inesperado: %+v", decoded)
	}
}

func TestWebhook_SSRFAndRedirectProtection(t *testing.T) {
	blockedURLs := []struct {
		name          string
		url           string
		allowLoopback bool
	}{
		{"AWS/Cloud metadata IP", "https://169.254.169.254/latest/meta-data/", true},
		{"Private RFC1918 LAN IP", "https://192.168.1.50/webhook", true},
		{"Private 10.x IP", "https://10.0.0.15/webhook", true},
		{"HTTP to external host", "http://hooks.example.com/webhook", true},
		{"Loopback blocked in production", "http://127.0.0.1:8080/webhook", false},
		{"Localhost blocked in production", "https://localhost:8443/webhook", false},
	}

	for _, tc := range blockedURLs {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateTargetURL(tc.url, tc.allowLoopback); err == nil {
				t.Fatalf("se esperaba bloqueo anti-SSRF para %s", tc.url)
			}
		})
	}

	t.Run("HTTP 302 redirect is not followed", func(t *testing.T) {
		redirectFollowed := false
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectFollowed = true
			w.WriteHeader(http.StatusOK)
		}))
		defer targetSrv.Close()

		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL, http.StatusFound)
		}))
		defer redirSrv.Close()

		d, err := NewDispatcher(redirSrv.URL, "secret123", true)
		if err != nil {
			t.Fatalf("NewDispatcher error: %v", err)
		}
		defer d.Close()

		err = d.DeliverSync(context.Background(), newEnvelope(EventAppSecretRotated, "uid:1", map[string]interface{}{"app_id": "my-app"}))
		if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Fatalf("se esperaba rechazo de redirección HTTP 302, obtenido: %v", err)
		}
		if redirectFollowed {
			t.Fatalf("el cliente HTTP siguió una redirección indebidamente")
		}
	})
}
