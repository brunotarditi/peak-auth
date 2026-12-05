package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"peak-auth/internal/audit"
	"peak-auth/internal/service"
	"peak-auth/internal/storage"
	"peak-auth/internal/util"
	"peak-auth/internal/webhook"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

type ApplicationController struct {
	BaseController
	AppService     service.ApplicationService
	UserService    service.UserService
	RuleService    service.ApplicationRuleService
	RoleService    service.RoleService
	StorageService storage.StorageService
}

// GetFormApp renderiza el formulario de creación de aplicación
func (ctrl *ApplicationController) GetFormApp(c *gin.Context) {
	ctrl.renderAdmin(c, "app_new.html", gin.H{
		"FormAction": "/admin/apps",
		"IsEdit":     false,
		"Breadcrumbs": []gin.H{
			{"Label": "Apps", "URL": "/admin"},
			{"Label": "Nueva aplicación"},
		},
		"Title":          "Nueva aplicación",
		"Action":         "Crear aplicación",
		"NameValue":      "",
		"NameReadonly":   false,
		"NameDisabled":   false,
		"NameClass":      "",
		"HelpText":       "El AppID se generará automáticamente",
		"IsActive":       true,
		"IsLocked":       false,
		"SubmitDisabled": true,
		"StatusApp":      "Activar inmediatamente",
	})
}

// GetEditApp renderiza el formulario de edición de aplicación
func (ctrl *ApplicationController) GetEditApp(c *gin.Context) {
	id := c.Param("id")
	app, err := ctrl.AppService.GetAppDetails(id)
	if err != nil {
		ctrl.renderError(c, http.StatusNotFound, "No Encontrada", "La aplicación solicitada no existe.")
		return
	}
	statusText := "Estado de la Aplicación (Inactiva)"
	if app.IsActive {
		statusText = "Estado de la Aplicación (Activa)"
	}

	ctrl.renderAdmin(c, "app_new.html", gin.H{
		"App":        app,
		"FormAction": "/admin/apps/" + app.AppID,
		"IsEdit":     true,
		"Breadcrumbs": []gin.H{
			{"Label": "Apps", "URL": "/admin"},
			{"Label": app.Name, "URL": "/admin/apps/" + app.AppID},
			{"Label": "Editar"},
		},
		"Title":            "Editar " + app.Name,
		"Action":           "Guardar cambios",
		"NameValue":        app.Name,
		"DescriptionValue": app.Description,
		"RedirectURLValue": app.RedirectURL,
		"NameReadonly":     true,
		"NameDisabled":     true,
		"NameClass":        "opacity-60 cursor-not-allowed",
		"HelpText":         "El nombre no puede modificarse después de la creación",
		"IsActive":         app.IsActive,
		"IsLocked":         app.AppID == util.AppIdPeakAuth,
		"SubmitDisabled":   true,
		"StatusApp":        statusText,
	})
}

// extractRedirectURL obtiene la URL de redirección aceptando tanto redirect_url como redirect_uri.
func extractRedirectURL(c *gin.Context) string {
	if val := strings.TrimSpace(c.PostForm("redirect_url")); val != "" {
		return val
	}
	return strings.TrimSpace(c.PostForm("redirect_uri"))
}

// PostFormApp crea una nueva aplicación
func (ctrl *ApplicationController) PostFormApp(c *gin.Context) {
	name := strings.TrimSpace(c.PostForm("name"))
	description := strings.TrimSpace(c.PostForm("description"))
	redirectURL := extractRedirectURL(c)
	isActive := c.PostForm("is_active") == "on"

	renderNewForm := func(status int, nameErr, redirectErr string) {
		data := gin.H{
			"FormAction":       "/admin/apps",
			"IsEdit":           false,
			"Breadcrumbs":      []gin.H{{"Label": "Apps", "URL": "/admin"}, {"Label": "Nueva aplicación"}},
			"Title":            "Nueva aplicación",
			"Action":           "Crear aplicación",
			"NameValue":        name,
			"DescriptionValue": description,
			"RedirectURLValue": redirectURL,
			"NameReadonly":     false,
			"NameDisabled":     false,
			"NameClass":        "",
			"HelpText":         "El AppID se generará automáticamente",
			"IsActive":         isActive,
			"IsLocked":         false,
			"SubmitDisabled":   false,
			"StatusApp":        "Activar inmediatamente",
			"Error":            nameErr,
			"RedirectError":    redirectErr,
		}
		if email, exists := c.Get("user_email"); exists {
			data["UserEmail"] = email
		}
		if token, exists := c.Get("csrf_token"); exists {
			data["CSRFToken"] = token
		}
		c.HTML(status, "app_new.html", data)
	}

	if name == "" {
		renderNewForm(http.StatusBadRequest, "El nombre de la aplicación es requerido.", "")
		return
	}

	// Validar que no exista otra app con el mismo nombre
	if err := ctrl.AppService.ValidateAppNameUnique(name); err != nil {
		renderNewForm(http.StatusBadRequest, err.Error(), "")
		return
	}

	// Validar redirectURL antes de llamar a CreateApp
	if redirectURL == "" {
		renderNewForm(http.StatusBadRequest, "", "La URL de redirección es obligatoria.")
		return
	}
	if err := service.ValidateRedirectURISecurity(redirectURL); err != nil {
		renderNewForm(http.StatusBadRequest, "", err.Error())
		return
	}

	userID, _ := authenticatedUserID(c)

	app, plainSecret, err := ctrl.AppService.CreateApp(name, description, redirectURL, isActive, userID)
	if err != nil {
		ctrl.internalErrorHTML(c, "PostFormApp.CreateApp", err, "No se pudo crear la aplicación. Intente nuevamente.")
		return
	}

	audit.Event(c, "app.create", "app="+app.AppID)

	ctrl.renderAdmin(c, "app_created.html", gin.H{
		"App":         app,
		"PlainSecret": plainSecret,
		"Breadcrumbs": []gin.H{{"Label": "Apps", "URL": "/admin"}, {"Label": "Nueva aplicación"}, {"Label": "Creada"}},
		"Title":       "Aplicación creada",
	})
}

// UpdateFormApp actualiza una aplicación (descripción y estado activo/inactivo).
func (ctrl *ApplicationController) UpdateFormApp(c *gin.Context) {
	id := c.Param("id")
	_ = c.PostForm("name")
	description := strings.TrimSpace(c.PostForm("description"))
	redirectURL := extractRedirectURL(c)
	isActive := c.PostForm("is_active") == "on"

	// La app raíz no puede desactivarse.
	if !isActive && id == util.AppIdPeakAuth {
		ctrl.renderAdmin(c, "error.html", gin.H{
			"error":       "La aplicación principal (Peak Auth Raíz) no puede ser desactivada. Es el núcleo del sistema SSO.",
			"Title":       "Operación bloqueada",
			"Breadcrumbs": []gin.H{{"Label": "Apps", "URL": "/admin"}, {"Label": "Error"}},
		})
		return
	}

	if id != util.AppIdPeakAuth {
		if redirectURL == "" {
			ctrl.renderError(c, http.StatusBadRequest, "Datos Inválidos", "La URL de redirección es obligatoria.")
			return
		}

		if err := service.ValidateRedirectURISecurity(redirectURL); err != nil {
			ctrl.renderError(c, http.StatusBadRequest, "URL de Redirección Inválida", err.Error())
			return
		}
	} else {
		redirectURL = ""
	}

	if err := ctrl.AppService.UpdateApp(id, description, redirectURL, isActive); err != nil {
		ctrl.internalErrorHTML(c, "UpdateFormApp", err, "No se pudo actualizar la aplicación.")
		return
	}

	c.Redirect(http.StatusSeeOther, "/admin")
}

// PostDeleteApp maneja la eliminación real (lógica) de una aplicación
func (ctrl *ApplicationController) PostDeleteApp(c *gin.Context) {
	id := c.Param("id")

	if id == util.AppIdPeakAuth {
		ctrl.renderError(c, http.StatusBadRequest, "Operación Bloqueada", "La aplicación principal (Peak Auth Raíz) no puede ser eliminada.")
		return
	}

	app, err := ctrl.AppService.GetAppDetails(id)
	if err != nil {
		ctrl.renderError(c, http.StatusNotFound, "No Encontrada", "La aplicación solicitada no existe.")
		return
	}

	access, ok := getApplicationAccess(c, app)
	if !ok {
		ctrl.renderError(c, http.StatusUnauthorized, "No autenticado", "La sesión de usuario no es válida.")
		return
	}

	if !access.IsRoot && !access.IsOwner {
		ctrl.renderError(c, http.StatusForbidden, "Acceso Denegado", "Solo el propietario (OWNER) o un administrador ROOT pueden eliminar esta aplicación.")
		return
	}

	if err := ctrl.AppService.DeleteApp(id); err != nil {
		ctrl.internalErrorHTML(c, "PostDeleteApp", err, "No se pudo eliminar la aplicación.")
		return
	}

	audit.Event(c, "app.delete", "app="+id)

	c.Redirect(http.StatusSeeOther, "/admin")
}

// GetAppDetails muestra los detalles de una aplicación
func (ctrl *ApplicationController) GetAppDetails(c *gin.Context) {
	id := c.Param("id")
	app, err := ctrl.AppService.GetAppDetails(id)
	if err != nil {
		ctrl.renderError(c, http.StatusNotFound, "No Encontrada", "La aplicación solicitada no existe o fue eliminada.")
		return
	}
	rules, _ := ctrl.RuleService.FindRulesByAppID(app.ID)
	users, _ := ctrl.UserService.FindUserByAppID(id)
	roles, _ := ctrl.RoleService.FindVisibleForApp(app.ID)

	var regPolicy *util.RegistrationPolicy
	var pwdPolicy *util.PasswordPolicy
	var sessionPolicy *util.SessionPolicy
	var authzPolicy *util.AuthzPolicy
	var mfaPolicy *util.MfaPolicy
	var corsPolicy *util.CorsPolicy

	for _, r := range rules {
		switch r.Code {
		case util.REGISTRATION_POLICY:
			regPolicy, _ = util.ParseRegistrationPolicy(r.Value)
		case util.PWD_POLICY:
			var p util.PasswordPolicy
			if err := json.Unmarshal(r.Value, &p); err == nil {
				pwdPolicy = &p
			}
		case util.SESSION_POLICY:
			sessionPolicy, _ = util.ParseSessionPolicy(r.Value)
		case util.AUTHZ_POLICY:
			authzPolicy, _ = util.ParseAuthzPolicy(r.Value)
		case util.MFA_POLICY:
			mfaPolicy, _ = util.ParseMfaPolicy(r.Value)
		case util.CORS_POLICY:
			corsPolicy, _ = util.ParseCorsPolicy(r.Value)
		}
	}

	if mfaPolicy == nil {
		mfaPolicy = &util.MfaPolicy{Mode: "OPTIONAL"}
	}
	if corsPolicy == nil {
		corsPolicy = &util.CorsPolicy{AllowedOrigins: []string{"*"}, AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}, AllowedHeaders: []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-App-ID", "X-Request-ID"}, MaxAge: 7200}
	}

	access, ok := getApplicationAccess(c, app)
	if !ok {
		ctrl.renderError(c, http.StatusUnauthorized, "No autenticado", "La sesión de usuario no es válida.")
		return
	}

	ctrl.renderAdmin(c, "app_show.html", gin.H{
		"App":           app,
		"Rules":         rules,
		"RegPolicy":     regPolicy,
		"PwdPolicy":     pwdPolicy,
		"SessionPolicy": sessionPolicy,
		"AuthzPolicy":   authzPolicy,
		"MfaPolicy":     mfaPolicy,
		"CorsPolicy":    corsPolicy,
		"HasCorsPolicy": corsPolicy != nil && len(corsPolicy.AllowedOrigins) > 0,
		"CorsJsonRaw":  util.FormatCorsAsCloudflareJSON(corsPolicy),
		"UserCount":     len(users),
		"Users":         users,
		"Roles":         roles,
		"IsRoot":        access.IsRoot,
		"IsOwner":       access.IsOwner,
		"CanManage":     access.IsRoot || access.IsOwner,
		"Breadcrumbs": []gin.H{
			{"Label": "Apps", "URL": "/admin"},
			{"Label": app.Name},
		},
		"Title": app.Name,
	})
}

// PostRegenerateSecret regenera el secreto de una aplicación
func (ctrl *ApplicationController) PostRegenerateSecret(c *gin.Context) {
	id := c.Param("id")

	app, err := ctrl.AppService.GetAppDetails(id)
	if err != nil {
		ctrl.internalErrorHTML(c, "PostRegenerateSecret", err, "No se pudo obtener la aplicación.")
		return
	}

	access, ok := getApplicationAccess(c, app)
	if !ok {
		ctrl.internalErrorHTML(c, "PostRegenerateSecret.AuthenticatedUser", fmt.Errorf("authenticated user not found"), "No se pudo validar la sesión.")
		return
	}

	if !access.IsRoot && !access.IsOwner {
		ctrl.renderError(c, http.StatusForbidden, "Acceso Denegado", "Solo el propietario (OWNER) o un administrador ROOT pueden regenerar el secreto de la aplicación.")
		return
	}

	plainSecret, err := ctrl.AppService.RegenerateSecret(id)
	if err != nil {
		ctrl.internalErrorHTML(c, "PostRegenerateSecret", err, "No se pudo regenerar el secreto de la aplicación.")
		return
	}

	audit.Event(c, "app.secret.regenerate", "app="+id)
	actorEmailVal, _ := c.Get("user_email")
	actorStr, _ := actorEmailVal.(string)
	webhook.Emit(webhook.EventAppSecretRotated, actorStr, map[string]interface{}{
		"app_id": id,
	})

	app, _ = ctrl.AppService.GetAppDetails(id)

	ctrl.renderAdmin(c, "app_created.html", gin.H{
		"App":         app,
		"PlainSecret": plainSecret,
		"Breadcrumbs": []gin.H{
			{"Label": "Apps", "URL": "/admin"},
			{"Label": app.Name, "URL": "/admin/apps/" + id},
			{"Label": "Nuevo secreto"},
		},
		"Title": "Nuevo secreto - " + app.Name,
	})
}

// PostTransferOwnership transfiere la propiedad de la aplicación a otro usuario.
func (ctrl *ApplicationController) PostTransferOwnership(c *gin.Context) {
	id := c.Param("id")

	var targetUserID uint
	rawID := strings.TrimSpace(c.PostForm("new_owner_id"))
	if rawID != "" {
		parsed, err := strconv.ParseUint(rawID, 10, 32)
		if err != nil {
			ctrl.renderError(c, http.StatusBadRequest, "Datos Inválidos", "ID de nuevo propietario inválido.")
			return
		}
		targetUserID = uint(parsed)
	} else {
		targetEmail := strings.TrimSpace(c.PostForm("new_owner_email"))
		if targetEmail == "" {
			ctrl.renderError(c, http.StatusBadRequest, "Datos Inválidos", "Debe especificar el nuevo propietario.")
			return
		}
		user, err := ctrl.UserService.FindVerifiedUser(targetEmail)
		if err != nil {
			ctrl.renderError(c, http.StatusNotFound, "Usuario No Encontrado", "El usuario indicado no existe o no está verificado.")
			return
		}
		targetUserID = user.ID
	}

	currentUserID, ok := authenticatedUserID(c)
	if !ok {
		ctrl.renderError(c, http.StatusUnauthorized, "No autenticado", "La sesión de usuario no es válida.")
		return
	}

	if err := ctrl.AppService.TransferOwnership(id, currentUserID, targetUserID); err != nil {
		ctrl.renderError(c, http.StatusBadRequest, "Error al Transferir", err.Error())
		return
	}

	audit.Event(c, "app.ownership.transfer", fmt.Sprintf("app=%s new_owner_id=%d", id, targetUserID))

	c.Redirect(http.StatusSeeOther, "/admin/apps/"+id)
}

// GetAppRules redirige a los detalles de la aplicación
func (ctrl *ApplicationController) GetAppRules(c *gin.Context) {
	id := c.Param("id")
	c.Redirect(http.StatusMovedPermanently, "/admin/apps/"+id)
}

// Branding methods remain as compatibility adapters for existing callers.
func (ctrl *ApplicationController) brandingController() *ApplicationBrandingController {
	return NewApplicationBrandingController(ctrl.AppService, ctrl.RuleService, ctrl.StorageService)
}

func (ctrl *ApplicationController) GetAppBranding(c *gin.Context) {
	ctrl.brandingController().GetAppBranding(c)
}

func (ctrl *ApplicationController) PostAppBranding(c *gin.Context) {
	ctrl.brandingController().PostAppBranding(c)
}

func (ctrl *ApplicationController) PostAppThemeReset(c *gin.Context) {
	ctrl.brandingController().PostAppThemeReset(c)
}

func (ctrl *ApplicationController) PostAppUploadLogo(c *gin.Context) {
	ctrl.brandingController().PostAppUploadLogo(c)
}

func (ctrl *ApplicationController) PostAppUploadFavicon(c *gin.Context) {
	ctrl.brandingController().PostAppUploadFavicon(c)
}
