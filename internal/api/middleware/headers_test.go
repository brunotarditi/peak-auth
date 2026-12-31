package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBaseSecurityHeaders_CrossOriginResourcePolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(BaseSecurityHeaders())
	r.Any("/*path", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	tests := []struct {
		name     string
		method   string
		path     string
		expected string
	}{
		{
			name:     "static logo allows cross-origin for emails",
			method:   http.MethodGet,
			path:     "/static/img/logo.png",
			expected: "cross-origin",
		},
		{
			name:     "static logo HEAD allows cross-origin",
			method:   http.MethodHead,
			path:     "/static/img/logo.png",
			expected: "cross-origin",
		},
		{
			name:     "uploaded avatars and logos allow cross-origin",
			method:   http.MethodGet,
			path:     "/static/uploads/app-logo.png",
			expected: "cross-origin",
		},
		{
			name:     "static js stays same-origin",
			method:   http.MethodGet,
			path:     "/static/js/app.js",
			expected: "same-origin",
		},
		{
			name:     "admin and login pages stay same-origin",
			method:   http.MethodGet,
			path:     "/oauth/login",
			expected: "same-origin",
		},
		{
			name:     "api endpoints stay same-origin",
			method:   http.MethodGet,
			path:     "/api/v1/users",
			expected: "same-origin",
		},
		{
			name:     "path traversal under static img stays same-origin",
			method:   http.MethodGet,
			path:     "/static/img/../js/app.js",
			expected: "same-origin",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			r.ServeHTTP(w, req)

			got := w.Header().Get("Cross-Origin-Resource-Policy")
			if got != tc.expected {
				t.Errorf("CORP header for %s %s = %q, want %q", tc.method, tc.path, got, tc.expected)
			}
		})
	}
}

func TestBaseSecurityHeaders_CSPAndPermissionsAndNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(BaseSecurityHeaders())
	r.Any("/*path", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	t.Run("admin login sets strict script-src, form-action self, permissions-policy, and no-store", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/admin/login", nil)
		r.ServeHTTP(w, req)

		csp := w.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Errorf("script-src must not contain 'unsafe-inline', got: %s", csp)
		}
		if !strings.Contains(csp, "script-src 'self' https://challenges.cloudflare.com;") {
			t.Errorf("unexpected script-src directive in CSP: %s", csp)
		}
		if !strings.Contains(csp, "form-action 'self';") {
			t.Errorf("expected form-action 'self' on /admin/login, got: %s", csp)
		}

		if got := w.Header().Get("Permissions-Policy"); got != permissionsPolicy {
			t.Errorf("Permissions-Policy = %q, want %q", got, permissionsPolicy)
		}
		if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("expected Cache-Control no-store on /admin/login, got %q", got)
		}
	})

	t.Run("oauth login keeps form-action * for external redirect_uri and sets no-store", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/oauth/login", nil)
		r.ServeHTTP(w, req)

		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "form-action *;") {
			t.Errorf("expected form-action * on /oauth/login for OAuth redirect flows, got: %s", csp)
		}
		if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("expected Cache-Control no-store on /oauth/login, got %q", got)
		}
	})

	t.Run("public legal page does not force no-store", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/terms", nil)
		r.ServeHTTP(w, req)

		if got := w.Header().Get("Cache-Control"); got != "" {
			t.Errorf("expected no Cache-Control on /terms, got %q", got)
		}
	})
}
