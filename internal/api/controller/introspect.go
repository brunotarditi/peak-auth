package controller

import (
	"net/http"
	"peak-auth/internal/api/request"
	"peak-auth/internal/api/response"
	"peak-auth/internal/auth"
	"peak-auth/internal/store/model"
	"peak-auth/internal/store/repo"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

type IntrospectController struct {
	TokenManager *auth.JWTManager
	UserRepo     repo.UserRepository
	UarRepo      repo.UserApplicationRoleRepository
}

// Introspect valida un token y devuelve su estado actual, incluyendo verificación
// de revocación mediante authz_version. Este endpoint permite a las aplicaciones
// relying party verificar tokens en tiempo real en lugar de confiar únicamente
// en la validación offline mediante JWKS.
//
// POST /api/v1/introspect
// Requiere autenticación de aplicación mediante X-App-Id y X-App-Secret
func (ctrl *IntrospectController) Introspect(c *gin.Context) {
	var req request.IntrospectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token es requerido"})
		return
	}

	// Verificar firma, expiración y claims estándar
	claims, err := ctrl.TokenManager.VerifyToken(req.Token)
	if err != nil {
		// Token inválido, expirado o con firma incorrecta
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	appValue, exists := c.Get("app")
	if !exists {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}
	authenticatedApp, ok := appValue.(model.Application)
	if !ok || !authenticatedApp.IsActive || claims.AppID == "" || claims.AppID != authenticatedApp.AppID {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	// Rechazar tokens que no sean access tokens finales (ej. mfa_pending o sso_session)
	if claims.TokenType != "access" {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	// Soporte para tokens M2M (RFC 6749 §4.4 client_credentials) cuyo sub es el client_id de la aplicación
	userID, parseErr := strconv.ParseUint(claims.Subject, 10, 32)
	if claims.GrantType == "client_credentials" || (parseErr != nil && claims.Subject == authenticatedApp.AppID) {
		if claims.Subject != authenticatedApp.AppID {
			c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
			return
		}
		resp := response.IntrospectResponse{
			Active:      true,
			Sub:         claims.Subject,
			Username:    claims.Username,
			Aud:         claims.AppID,
			ClientID:    claims.AppID,
			TokenType:   claims.TokenType,
			MfaVerified: claims.MfaVerified,
			Roles:       claims.Roles,
		}
		if claims.Issuer != "" {
			resp.Iss = claims.Issuer
		}
		if claims.ExpiresAt != nil {
			resp.Exp = claims.ExpiresAt.Unix()
		}
		if claims.IssuedAt != nil {
			resp.Iat = claims.IssuedAt.Unix()
		}
		if len(claims.Roles) > 0 {
			resp.Scope = strings.Join(claims.Roles, " ")
		}
		c.JSON(http.StatusOK, resp)
		return
	}

	if parseErr != nil {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	// Verificar estado del usuario y authz_version para detectar revocación
	user, err := ctrl.UserRepo.FindById(uint(userID))
	if err != nil || !user.IsActive || !user.IsVerified {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	// Si la contraseña fue restablecida con posterioridad a la emisión del token, invalidarlo
	if user.PasswordChangedAt != nil && claims.IssuedAt != nil {
		if claims.IssuedAt.Time.Before(*user.PasswordChangedAt) {
			c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
			return
		}
	}

	// Verificar que el token no haya sido revocado (authz_version mismatch)
	if claims.AuthzVersion != user.AuthzVersion {
		c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
		return
	}

	// Verificar que el usuario aún tenga acceso a la aplicación
	// (esto es opcional pero recomendado para mayor seguridad)
	if claims.AppID != "" && ctrl.UarRepo != nil {
		// Obtener la aplicación desde el contexto (inyectada por AppAuthMiddleware)
		appID, exists := c.Get("app_id")
		if exists {
			appIDUint, ok := appID.(uint)
			if ok {
				belongs, err := ctrl.UarRepo.BelongsToApp(uint(userID), appIDUint)
				if err != nil || !belongs {
					c.JSON(http.StatusOK, response.IntrospectResponse{Active: false})
					return
				}
			}
		}
	}

	// Token válido y activo
	response := response.IntrospectResponse{
		Active:      true,
		Sub:         claims.Subject,
		Username:    claims.Username,
		Aud:         claims.AppID,
		TokenType:   claims.TokenType,
		MfaVerified: claims.MfaVerified,
		Roles:       claims.Roles,
	}

	if claims.Issuer != "" {
		response.Iss = claims.Issuer
	}
	if claims.ExpiresAt != nil {
		response.Exp = claims.ExpiresAt.Unix()
	}
	if claims.IssuedAt != nil {
		response.Iat = claims.IssuedAt.Unix()
	}
	if claims.AppID != "" {
		response.ClientID = claims.AppID
	}
	if len(claims.Roles) > 0 {
		response.Scope = strings.Join(claims.Roles, " ")
	}

	c.JSON(http.StatusOK, response)
}
