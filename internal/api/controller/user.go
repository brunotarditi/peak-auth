package controller

import (
	"errors"
	"fmt"
	"net/http"
	"peak-auth/internal/audit"
	"peak-auth/internal/service"
	"peak-auth/internal/storage"
	"peak-auth/internal/util"
	"peak-auth/internal/webhook"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type UserController struct {
	BaseController
	UserService    service.UserService
	AppService     service.ApplicationService
	RuleService    service.ApplicationRuleService
	RoleService    service.RoleService
	MfaService     service.MfaService
	StorageService storage.StorageService
}

// GetResetPassword muestra el formulario de cambio de contraseña
func (c *UserController) GetResetPassword(ctx *gin.Context) {
	// Intentar obtener el token desde la cookie segura (flujo desde verificación de email)
	token, err := ctx.Cookie("reset_token")

	// Fallback al parámetro query para compatibilidad con correos de reseteo directo
	if err != nil || token == "" {
		token = ctx.Query("token")
	}

	if token == "" {
		c.renderError(ctx, http.StatusBadRequest, "Token requerido", "El token de restablecimiento es requerido.")
		return
	}

	// Cabeceras defensivas para evitar almacenamiento en caché o fugas por Referer
	ctx.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	ctx.Header("Pragma", "no-cache")
	ctx.Header("Expires", "0")
	ctx.Header("Referrer-Policy", "no-referrer")

	// Renderizamos el template de reset-password
	csrf, _ := ctx.Get("csrf_token")
	isExpired := ctx.Query("required") == "true" || ctx.Query("expired") == "true"
	ctx.HTML(200, "reset_password.html", gin.H{
		"token":          token,
		"CSRFToken":      csrf,
		"IsExpired":      isExpired,
		"PasswordPolicy": c.resolveResetPasswordPolicy(strings.TrimSpace(ctx.Query("client_id"))),
	})
}

// resolveResetPasswordPolicy determina la PWD_POLICY que se mostrará como checklist en /reset-password.
//   - Si viene client_id y la app existe: se usa su PWD_POLICY o, si no tiene, la política base de util
//     (mismo criterio que aplica UserService.ResetPassword al validar).
//   - Si no viene client_id o la app no existe: se usa la PWD_POLICY de la app raíz peak-auth y,
//     en su defecto, la política base de util.
//
// Nunca falla: ante cualquier error retorna la política base para no bloquear el formulario.
func (c *UserController) resolveResetPasswordPolicy(clientID string) util.PasswordPolicy {
	defaults := util.DefaultPasswordPolicy()
	if c.AppService == nil || c.RuleService == nil {
		return defaults
	}

	if clientID != "" && clientID != util.AppIdPeakAuth {
		if app, err := c.AppService.GetAppDetails(clientID); err == nil && app.ID != 0 {
			if p, ok := c.findPasswordPolicy(app.ID); ok {
				return p
			}
			return defaults
		}
	}

	if root, err := c.AppService.GetAppDetails(util.AppIdPeakAuth); err == nil && root.ID != 0 {
		if p, ok := c.findPasswordPolicy(root.ID); ok {
			return p
		}
	}
	return defaults
}

// findPasswordPolicy busca y decodifica la regla PWD_POLICY de una aplicación.
func (c *UserController) findPasswordPolicy(appID uint) (util.PasswordPolicy, bool) {
	rules, err := c.RuleService.FindRulesByAppID(appID)
	if err != nil {
		return util.PasswordPolicy{}, false
	}
	for _, r := range rules {
		if r.Code != util.PWD_POLICY {
			continue
		}
		p, err := util.ParsePasswordPolicy(r.Value)
		if err != nil {
			return util.PasswordPolicy{}, false
		}
		if p.MinLength > util.BcryptMaxPasswordBytes {
			p.MinLength = util.BcryptMaxPasswordBytes
		}
		if p.MinLength < 0 {
			p.MinLength = 0
		}
		return *p, true
	}
	return util.PasswordPolicy{}, false
}

// PostResetPassword procesa el cambio de contraseña
func (c *UserController) PostResetPassword(ctx *gin.Context) {
	token := ctx.PostForm("token")
	password := ctx.PostForm("password")
	confirm := ctx.PostForm("confirm_password")

	if token == "" || password == "" {
		ctx.String(http.StatusBadRequest, "El token y la contraseña son requeridos")
		return
	}

	if password != confirm {
		ctx.String(http.StatusBadRequest, "Las contraseñas no coinciden")
		return
	}

	if err := c.UserService.ResetPassword(token, password); err != nil {
		ctx.String(http.StatusBadRequest, "No se pudo actualizar la contraseña. Verifique que el enlace sea válido y no haya expirado.")
		return
	}

	// Limpiar la cookie reset_token tras completar el restablecimiento con éxito
	ctx.SetSameSite(http.SameSiteStrictMode)
	ctx.SetCookie("reset_token", "", -1, "/reset-password", "", util.IsProduction(), true)

	ctx.String(http.StatusOK, "Contraseña actualizada. Ya puedes iniciar sesión en tu aplicación.")
}

// Refresh maneja la renovación de tokens vía refresh token
func (c *UserController) Refresh(ctx *gin.Context) {
	// Directivas de no almacenamiento en caché conforme a RFC 6749
	ctx.Header("Cache-Control", "no-store")
	ctx.Header("Pragma", "no-cache")

	var req struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}

	if err := ctx.ShouldBindJSON(&req); err != nil {
		ctx.JSON(400, gin.H{"error": "Refresh token es requerido"})
		return
	}

	resp, err := c.UserService.Refresh(req.RefreshToken, ctx.ClientIP(), ctx.GetHeader("User-Agent"))
	if err != nil {
		ctx.JSON(401, gin.H{"error": "No se pudo renovar la sesión"})
		return
	}

	ctx.JSON(200, resp)
}

// RevokeUserAccess revoca el acceso de un usuario a una aplicación
func (ctrl *UserController) RevokeUserAccess(c *gin.Context) {
	appIDParam := c.Param("id")
	userIDParam := c.Param("user_id")

	app, err := ctrl.AppService.GetAppDetails(appIDParam)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "App no encontrada"})
		return
	}

	parsedUserID, err := strconv.ParseUint(strings.TrimSpace(userIDParam), 10, 32)
	if err != nil || parsedUserID == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID de usuario inválido"})
		return
	}
	userID := uint(parsedUserID)

	currentUserIDVal, exists := c.Get("user_id")
	if exists {
		if currentUserID, ok := currentUserIDVal.(uint); ok && currentUserID == userID {
			c.JSON(http.StatusBadRequest, gin.H{"error": "No puedes revocar tu propio acceso a la aplicación"})
			return
		}
	}

	// Verificar que el usuario pertenece a la aplicación antes de revocar
	belongs, err := ctrl.AppService.UserBelongsToApp(userID, app.ID)
	if err != nil || !belongs {
		c.JSON(http.StatusNotFound, gin.H{"error": "El usuario no pertenece a esta aplicación"})
		return
	}

	// Defensa: ningún administrador de plataforma puede revocar el acceso del usuario ROOT a la app raíz
	if app.AppID == util.AppIdPeakAuth && ctrl.AppService.IsRootUser(userID, app.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "No se puede revocar el acceso al usuario ROOT de la plataforma"})
		return
	}

	if err := ctrl.AppService.RevokeUserFromApp(userID, app.ID); err != nil {
		internalErrorJSON(c, "RevokeUserFromApp", err)
		return
	}

	audit.Event(c, "user.revoke", fmt.Sprintf("app=%s user=%d", app.AppID, userID))
	actorEmailVal, _ := c.Get("user_email")
	actorStr, _ := actorEmailVal.(string)
	webhook.Emit(webhook.EventUserRevoked, actorStr, map[string]interface{}{
		"user_id": userID,
		"app_id":  app.AppID,
	})

	c.JSON(http.StatusOK, gin.H{"message": "Acceso revocado"})
}

// GetAppUsers muestra los usuarios de una aplicación
func (ctrl *UserController) GetAppUsers(c *gin.Context) {
	appIDParam := c.Param("id")

	app, err := ctrl.AppService.GetAppDetails(appIDParam)
	if err != nil {
		ctrl.renderError(c, http.StatusNotFound, "No Encontrada", "Aplicación no encontrada.")
		return
	}

	pageStr := c.DefaultQuery("page", "1")
	var page int
	if _, err := fmt.Sscanf(pageStr, "%d", &page); err != nil || page < 1 {
		page = 1
	}
	limit := 10

	users, total, err := ctrl.UserService.FindUserByAppIDPaginated(app, page, limit)
	if err != nil {
		ctrl.internalErrorHTML(c, "GetAppUsers.FindUserByAppIDPaginated", err, "Error al cargar los usuarios.")
		return
	}

	currentUserID := uint(0)
	if val, exists := c.Get("user_id"); exists {
		if id, ok := val.(uint); ok {
			currentUserID = id
		}
	}

	for i := range users {
		if (app.OwnerID != nil && *app.OwnerID == users[i].ID) || strings.Contains(users[i].RoleName, "OWNER") {
			users[i].IsOwner = true
		}
		if ctrl.AppService.IsRootUser(users[i].ID, app.ID) || strings.Contains(users[i].RoleName, "ROOT") {
			users[i].IsRoot = true
		}
		if currentUserID > 0 && users[i].ID == currentUserID {
			users[i].IsSelf = true
		}
	}

	roles, err := ctrl.RoleService.FindVisibleForApp(app.ID)
	if err != nil {
		ctrl.internalErrorHTML(c, "GetAppUsers.FindVisibleForApp", err, "Error al cargar los roles.")
		return
	}

	rules, _ := ctrl.RuleService.FindRulesByAppID(app.ID)
	maxFailedLogins := 5
	for _, r := range rules {
		if r.Code == "SESSION_POLICY" {
			if sess, err := util.ParseSessionPolicy(r.Value); err == nil && sess.MaxFailedLogins > 0 {
				maxFailedLogins = sess.MaxFailedLogins
			}
		}
	}

	totalPages := int((total + int64(limit) - 1) / int64(limit))
	if totalPages < 1 {
		totalPages = 1
	}

	pagesSlice := make([]int, totalPages)
	for i := 0; i < totalPages; i++ {
		pagesSlice[i] = i + 1
	}

	nextPg := page + 1
	if nextPg > totalPages {
		nextPg = totalPages
	}
	prevPg := page - 1
	if prevPg < 1 {
		prevPg = 1
	}

	ctrl.renderAdmin(c, "users.html", gin.H{
		"App":             app,
		"Users":           users,
		"TotalCount":      total,
		"CurrentPg":       page,
		"TotalPages":      totalPages,
		"NextPg":          nextPg,
		"PrevPg":          prevPg,
		"Pages":           pagesSlice,
		"Roles":           roles,
		"MaxFailedLogins": maxFailedLogins,
		"Breadcrumbs": []gin.H{
			{"Label": app.Name, "URL": "/admin/apps/" + app.AppID},
			{"Label": "Usuarios"},
		},
		"Title": "Usuarios - " + app.Name,
	})
}

// PostUnlockUser resetea el contador de intentos fallidos de los usuarios bloqueados
func (ctrl *UserController) PostUnlockUser(c *gin.Context) {
	appIDParam := c.Param("id")
	userIDStr := c.Param("user_id")
	parsedUserID, err := strconv.ParseUint(strings.TrimSpace(userIDStr), 10, 32)
	if err != nil || parsedUserID == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID de usuario inválido"})
		return
	}
	userID := uint(parsedUserID)

	// Verificar que la aplicación existe
	app, err := ctrl.AppService.GetAppDetails(appIDParam)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Aplicación no encontrada"})
		return
	}

	// Verificar que el usuario pertenece a la aplicación
	belongs, err := ctrl.AppService.UserBelongsToApp(userID, app.ID)
	if err != nil || !belongs {
		c.JSON(http.StatusForbidden, gin.H{"error": "El usuario no pertenece a esta aplicación"})
		return
	}

	if err := ctrl.UserService.UnlockUser(userID); err != nil {
		c.JSON(500, gin.H{"error": "No se pudo desbloquear al usuario"})
		return
	}

	c.JSON(200, gin.H{"message": "Usuario desbloqueado correctamente"})
}

// PostUpdateAccessTime actualiza o renueva la ventana de acceso temporal para un usuario en la aplicación
func (ctrl *UserController) PostUpdateAccessTime(c *gin.Context) {
	appIDParam := c.Param("id")
	userIDStr := c.Param("user_id")
	parsedUserID, err := strconv.ParseUint(strings.TrimSpace(userIDStr), 10, 32)
	if err != nil || parsedUserID == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID de usuario inválido"})
		return
	}
	userID := uint(parsedUserID)

	app, err := ctrl.AppService.GetAppDetails(appIDParam)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Aplicación no encontrada"})
		return
	}

	// Verificar si se solicitó acceso permanente
	isPermanent := c.PostForm("is_permanent") == "true" || c.PostForm("is_permanent") == "1" || c.PostForm("is_permanent") == "on"
	var startsAt, expiresAt *time.Time

	if !isPermanent {
		// Defensa: no se puede asignar acceso temporal al usuario ROOT ni al OWNER de la app
		if app.AppID == util.AppIdPeakAuth && ctrl.AppService.IsRootUser(userID, app.ID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "No se puede asignar acceso temporal al usuario ROOT"})
			return
		}
		if app.OwnerID != nil && *app.OwnerID == userID {
			c.JSON(http.StatusForbidden, gin.H{"error": "No se puede asignar acceso temporal al propietario (OWNER) de la aplicación"})
			return
		}

		preset := c.PostForm("duration_preset")
		customExpiresAt := c.PostForm("access_expires_at")
		exp, err := util.ParseAccessExpiration(preset, customExpiresAt)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if exp != nil {
			now := time.Now()
			startsAt = &now
			expiresAt = exp
		}
	}

	if err := ctrl.AppService.UpdateUserAccessTime(app.AppID, userID, startsAt, expiresAt); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	audit.Event(c, "user.access_time.update", fmt.Sprintf("app=%s user_id=%d permanent=%t", app.AppID, userID, isPermanent))
	c.JSON(http.StatusOK, gin.H{"message": "Acceso temporal actualizado con éxito"})
}

// SetupTOTP inicia el enrolamiento de TOTP para el usuario autenticado
func (ctrl *UserController) SetupTOTP(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	// Obtener email del usuario desde el contexto
	email := principal.Email

	resp, err := ctrl.MfaService.SetupTOTP(userID, email)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, resp)
}

// VerifyTOTP valida el código TOTP enviado para activar el factor
func (ctrl *UserController) VerifyTOTP(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Código es requerido"})
		return
	}

	recoveryCodes, err := ctrl.MfaService.VerifyAndActivateTOTP(userID, req.Code)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":        "TOTP activado con éxito",
		"recovery_codes": recoveryCodes,
	})
}

// DisableMFA desactiva el segundo factor para el usuario autenticado exigiendo confirmación de doble factor (contraseña + código MFA)
func (ctrl *UserController) DisableMFA(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Formato de solicitud inválido"})
		return
	}

	if req.Password == "" || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Se requieren tanto la contraseña como el código MFA para confirmar la desactivación"})
		return
	}

	user, err := ctrl.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Usuario no encontrado"})
		return
	}

	// 1. Validar factor de conocimiento (contraseña)
	if !util.CheckPasswordHash(req.Password, user.Password) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Contraseña incorrecta"})
		return
	}

	// 2. Validar factor de posesión (código TOTP o de recuperación)
	if ctrl.MfaService.ValidateTOTPCode(userID, req.Code) != nil && ctrl.MfaService.ValidateRecoveryCode(userID, req.Code) != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Código MFA incorrecto"})
		return
	}

	if err := ctrl.MfaService.DisableMFA(userID); err != nil {
		// Log the actual error server-side for diagnostics
		audit.Event(c, "mfa.disable.error", fmt.Sprintf("user=%d error=%v", userID, err))
		// Return a generic client-safe message without exposing database/infrastructure details
		c.JSON(http.StatusInternalServerError, gin.H{"error": "error interno"})
		return
	}

	audit.Event(c, "mfa.disable", fmt.Sprintf("user=%d", userID))
	c.JSON(http.StatusOK, gin.H{"message": "MFA desactivado correctamente"})
}

// BeginWebAuthnRegistration inicia el registro de una Passkey
func (ctrl *UserController) BeginWebAuthnRegistration(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID
	email := principal.Email

	options, sessionData, err := ctrl.MfaService.BeginWebAuthnRegistration(userID, email)
	if err != nil {
		// Internal error - log details server-side, return generic message to client
		internalErrorJSON(c, "BeginWebAuthnRegistration", err)
		return
	}

	// Guardar sesión en caché usando el userID como clave (para un solo registro a la vez por usuario)
	sessionKey := fmt.Sprintf("wa_reg_%d", userID)
	service.StoreWebAuthnSession(sessionKey, sessionData)

	c.JSON(http.StatusOK, options)
}

// FinishWebAuthnRegistration finaliza el registro de una Passkey
func (ctrl *UserController) FinishWebAuthnRegistration(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	sessionKey := fmt.Sprintf("wa_reg_%d", userID)
	// Atomically retrieve and delete the session to prevent replay attacks
	sessionData, exists := service.GetAndDeleteWebAuthnSession(sessionKey)
	if !exists {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Sesión WebAuthn expirada o no encontrada"})
		return
	}

	keyName := c.Query("name")
	if keyName == "" {
		keyName = c.GetHeader("X-Key-Name")
	}

	if err := ctrl.MfaService.FinishWebAuthnRegistration(userID, sessionData, c.Request, keyName); err != nil {
		// Distinguish between client validation errors and internal errors
		if errors.Is(err, service.ErrWebAuthnValidation) {
			// Client validation error - return fixed message without internal details
			c.JSON(http.StatusBadRequest, gin.H{"error": "Registro WebAuthn inválido"})
			return
		}
		// Internal error - log details server-side, return generic message to client
		internalErrorJSON(c, "FinishWebAuthnRegistration", err)
		return
	}

	// Si queremos devolver los códigos de recuperación para mostrarlos tras configurar
	status, _ := ctrl.MfaService.GetMfaStatus(userID)

	c.JSON(http.StatusOK, gin.H{
		"message": "Passkey configurada correctamente",
		"status":  status,
	})
}

// GetMfaStatus retorna el estado de MFA para el usuario autenticado
func (ctrl *UserController) GetMfaStatus(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	status, err := ctrl.MfaService.GetMfaStatus(userID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, status)
}

// ListWebAuthnKeys devuelve el listado de llaves físicas o passkeys registradas por el usuario.
func (ctrl *UserController) ListWebAuthnKeys(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	keys, err := ctrl.MfaService.ListWebAuthnCredentials(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"keys": keys})
}

// DeleteWebAuthnKey elimina una llave WebAuthn por su ID.
func (ctrl *UserController) DeleteWebAuthnKey(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	keyIDStr := c.Param("id")
	keyID, err := strconv.ParseUint(keyIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID de llave inválido"})
		return
	}

	if err := ctrl.MfaService.DeleteWebAuthnCredential(userID, uint(keyID)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	audit.Event(c, "mfa.webauthn.delete", fmt.Sprintf("user=%d key_id=%d", userID, keyID))

	c.JSON(http.StatusOK, gin.H{"message": "Llave de seguridad eliminada exitosamente"})
}

// RegenerateRecoveryCodes genera un nuevo conjunto de 10 códigos de recuperación invalidando los previos
func (ctrl *UserController) RegenerateRecoveryCodes(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	// Validar que el usuario tenga MFA activo
	status, err := ctrl.MfaService.GetMfaStatus(userID)
	if err != nil || (!status.TOTPConfigured && len(status.WebAuthnKeys) == 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Debes tener al menos un método de MFA configurado para regenerar códigos de recuperación"})
		return
	}

	codes, err := ctrl.MfaService.RegenerateRecoveryCodes(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Error al regenerar códigos de recuperación"})
		return
	}

	audit.Event(c, "mfa.recovery.regenerate", fmt.Sprintf("user=%d", userID))

	c.JSON(http.StatusOK, gin.H{
		"message":        "Códigos de recuperación regenerados con éxito",
		"recovery_codes": codes,
	})
}

// PostUploadAvatar procesa la subida de un avatar de perfil para el usuario autenticado.
func (ctrl *UserController) PostUploadAvatar(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	file, header, err := c.Request.FormFile("avatar")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Debe proporcionar una imagen para el avatar (campo 'avatar')"})
		return
	}

	if ctrl.StorageService == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Servicio de almacenamiento no disponible"})
		return
	}

	avatarURL, err := ctrl.StorageService.Upload(c.Request.Context(), file, header.Filename, storage.ScopedFolder(storage.FolderAvatars, fmt.Sprint(userID)))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := ctrl.UserService.UpdateAvatar(userID, avatarURL); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo actualizar el perfil"})
		return
	}

	audit.Event(c, "user.avatar.update", fmt.Sprintf("user=%d", userID))

	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"avatar_url": avatarURL,
		"message":    "Avatar actualizado exitosamente",
	})
}

// DeleteAvatar elimina el avatar del usuario autenticado.
func (ctrl *UserController) DeleteAvatar(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	if err := ctrl.UserService.UpdateAvatar(userID, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo eliminar el avatar"})
		return
	}

	audit.Event(c, "user.avatar.delete", fmt.Sprintf("user=%d", userID))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Avatar eliminado exitosamente",
	})
}

// GetProfile obtiene los datos del perfil del usuario autenticado.
func (ctrl *UserController) GetProfile(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	if ctrl.UserService == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Servicio de usuario no disponible"})
		return
	}

	user, err := ctrl.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Usuario no encontrado o no activo"})
		return
	}

	var birthDateStr string
	if !user.Profile.BirthDate.IsZero() {
		birthDateStr = user.Profile.BirthDate.Format("2006-01-02")
	}

	c.JSON(http.StatusOK, gin.H{
		"id":          user.ID,
		"email":       user.Email,
		"first_name":  user.Profile.FirstName,
		"last_name":   user.Profile.LastName,
		"birth_date":  birthDateStr,
		"avatar_url":  user.Profile.AvatarURL,
		"is_verified": user.IsVerified,
		"mfa_enabled": user.MfaEnabled,
	})
}

// PatchProfile actualiza los campos permitidos del perfil del usuario autenticado vía API REST.
func (ctrl *UserController) PatchProfile(c *gin.Context) {
	principal, ok := authenticatedPrincipal(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autenticado"})
		return
	}
	userID := principal.UserID

	var req struct {
		FirstName string `json:"first_name" form:"first_name"`
		LastName  string `json:"last_name" form:"last_name"`
		BirthDate string `json:"birth_date" form:"birth_date"`
		AvatarURL string `json:"avatar_url" form:"avatar_url"`
	}

	if err := c.ShouldBind(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Datos inválidos"})
		return
	}

	var birthDate time.Time
	if strings.TrimSpace(req.BirthDate) != "" {
		parsedDate, err := time.Parse("2006-01-02", strings.TrimSpace(req.BirthDate))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Formato de fecha inválido. Utilice YYYY-MM-DD"})
			return
		}
		birthDate = time.Date(parsedDate.Year(), parsedDate.Month(), parsedDate.Day(), 12, 0, 0, 0, time.UTC)
	}

	if ctrl.UserService == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Servicio de usuario no disponible"})
		return
	}

	if err := ctrl.UserService.UpdateProfile(userID, req.FirstName, req.LastName, birthDate, req.AvatarURL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	audit.Event(c, "user.profile.update", fmt.Sprintf("user=%d", userID))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Perfil actualizado exitosamente",
	})
}
