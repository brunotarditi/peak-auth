package middleware

import (
	"net/http"
	"peak-auth/internal/util"
	"strings"

	"github.com/gin-gonic/gin"
)

// contentSecurityPolicyBase define la CSP base de la aplicación.
// Todos los scripts se cargan desde archivos externos en /static/js/ (sin inline scripts ni on*=),
// por lo que script-src no requiere 'unsafe-inline'.
const contentSecurityPolicyBase = "default-src 'self'; " +
	"script-src 'self' https://challenges.cloudflare.com; " +
	"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
	"font-src 'self' https://fonts.gstatic.com data:; " +
	"img-src 'self' data: https:; " +
	"connect-src 'self' https://challenges.cloudflare.com; " +
	"frame-src https://challenges.cloudflare.com; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"frame-ancestors 'none';"

const permissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=()"

// BaseSecurityHeaders aplica cabeceras de seguridad a TODAS las respuestas
// (incluidas las páginas públicas de login, setup y reset).
func BaseSecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		formAction := "form-action *;"
		if isInternalFormActionRoute(c.Request) {
			formAction = "form-action 'self';"
		}

		csp := contentSecurityPolicyBase + " " + formAction
		if util.IsProduction() {
			csp += " upgrade-insecure-requests;"
		}

		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Header("Content-Security-Policy", csp)
		c.Header("Permissions-Policy", permissionsPolicy)
		c.Header("Cross-Origin-Opener-Policy", "same-origin")
		corp := "same-origin"
		if isPublicEmbeddableImageRequest(c.Request) {
			corp = "cross-origin"
		}
		c.Header("Cross-Origin-Resource-Policy", corp)
		c.Header("X-Permitted-Cross-Domain-Policies", "none")

		if isAuthNoStoreRoute(c.Request) {
			c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
			c.Header("Pragma", "no-cache")
			c.Header("Expires", "0")
		}

		// HSTS solo en producción (requiere HTTPS para tener sentido y no romper dev).
		if util.IsProduction() {
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		}

		c.Next()
	}
}

func isInternalFormActionRoute(req *http.Request) bool {
	if req == nil {
		return false
	}
	p := req.URL.Path
	return p == "/admin" || strings.HasPrefix(p, "/admin/") ||
		p == "/setup" || strings.HasPrefix(p, "/setup/") ||
		p == "/reset-password" || strings.HasPrefix(p, "/reset-password/") ||
		p == "/verify" || strings.HasPrefix(p, "/verify/")
}

func isAuthNoStoreRoute(req *http.Request) bool {
	if req == nil {
		return false
	}
	p := req.URL.Path
	return p == "/admin/login" || strings.HasPrefix(p, "/admin/login/") ||
		p == "/oauth/login" || strings.HasPrefix(p, "/oauth/login/") ||
		p == "/oauth/register" || strings.HasPrefix(p, "/oauth/register/") ||
		p == "/reset-password" || strings.HasPrefix(p, "/reset-password/") ||
		p == "/verify" || strings.HasPrefix(p, "/verify/") ||
		p == "/setup" || strings.HasPrefix(p, "/setup/")
}

func isPublicEmbeddableImageRequest(req *http.Request) bool {
	if req == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return false
	}
	p := req.URL.Path
	if strings.Contains(p, "..") {
		return false
	}
	return strings.HasPrefix(p, "/static/img/") || strings.HasPrefix(p, "/static/uploads/")
}

// SecurityHeaderMiddleware añade, además de las cabeceras base, política de no-caché
// para las rutas administrativas que muestran contenido sensible (evita que el
// botón "atrás" reexponga páginas tras el logout).
func SecurityHeaderMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		c.Header("Pragma", "no-cache")
		c.Header("Expires", "0")
		c.Next()
	}
}
