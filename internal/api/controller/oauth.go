package controller

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"peak-auth/internal/api/request"
	"peak-auth/internal/auth"
	"peak-auth/internal/service"
	"peak-auth/internal/util"
	"peak-auth/internal/webhook"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type OAuthController struct {
	BaseController
	OAuthService  service.OAuthService
	UserService   service.UserService
	MfaService    service.MfaService
	TokenManager  *auth.JWTManager
	RuleService   service.ApplicationRuleService
	AppService    service.ApplicationService
	BrokerService service.BrokerService
}

// AuthorizeEndpoint maneja GET /oauth/authorize
func (c *OAuthController) AuthorizeEndpoint(ctx *gin.Context) {
	clientID := ctx.Query("client_id")
	redirectURI := ctx.Query("redirect_uri")
	responseType := ctx.Query("response_type")
	state := ctx.Query("state")
	codeChallenge := ctx.Query("code_challenge")
	codeChallengeMethod := ctx.Query("code_challenge_method")

	if clientID == "" || redirectURI == "" || responseType != "code" {
		// No podemos redirigir a un lugar seguro si faltan parámetros clave
		c.renderError(ctx, http.StatusBadRequest, "Parámetros Inválidos", "Parámetros de autorización OAuth inválidos o incompletos.")
		return
	}

	// 0. Validar de antemano que la aplicación exista y que redirect_uri coincida con la registrada (prevención Open Redirect)
	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		c.renderError(ctx, http.StatusBadRequest, "Solicitud No Permitida", "Redirect URI o Client ID inválidos.")
		return
	}

	// 1. Validar sesión SSO exclusiva de Peak Auth (prevención de Cross-App Session Hijacking)
	cookie, err := ctx.Cookie("peak_session")
	var claims *auth.CustomClaims

	if err == nil && cookie != "" {
		claims, err = c.TokenManager.VerifySSOSessionToken(cookie)
	}

	if err != nil || claims == nil {
		// No hay sesión, redirigir a la pantalla de login público de OAuth propagando PKCE si vino
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	// Validar que el token no haya sido invalidado por cambio de contraseña o revocación
	if c.UserService != nil {
		user, err := c.UserService.FindVerifiedUserByID(userID)
		if err != nil || user == nil || !user.IsActive {
			// Usuario no encontrado, inactivo o no verificado - redirigir a login
			c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
			return
		}

		// Si la contraseña fue restablecida con posterioridad a la emisión del token, invalidarlo
		if user.PasswordChangedAt != nil && claims.IssuedAt != nil && claims.IssuedAt.Time.Before(*user.PasswordChangedAt) {
			c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
			return
		}

		// Verificar que el token no haya sido revocado (authz_version mismatch)
		if claims.AuthzVersion != user.AuthzVersion {
			c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
			return
		}
	}

	// Validar si la app destino exige MFA_POLICY y si el usuario tiene acceso
	if c.AppService != nil && c.RuleService != nil {
		targetApp, err := c.AppService.GetAppDetails(clientID)
		if err == nil {
			// Si el usuario en la sesión SSO actual no tiene acceso a esta aplicación,
			// redirigir a login para permitir identificarse con una cuenta con permisos.
			if err := c.RuleService.ValidateLogin(targetApp.ID, userID); err != nil {
				c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
				return
			}

			rules, _ := c.RuleService.FindRulesByAppID(targetApp.ID)
			for _, r := range rules {
				if r.Code == "MFA_POLICY" {
					policy, err := util.ParseMfaPolicy(r.Value)
					if err != nil {
						c.renderError(ctx, http.StatusInternalServerError, "Error Interno", "No se pudo interpretar la política de MFA.")
						return
					}
					if policy.Mode == "REQUIRED" {
						if !c.MfaService.IsMfaEnabled(userID) {
							mfaToken, _ := c.TokenManager.GenerateMFAPendingToken(userID, claims.Username, clientID)
							c.setMfaCookie(ctx, mfaToken)
							c.redirectToOAuthLogin(ctx, "/oauth/login/mfa/setup", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
							return
						}
						if !claims.MfaVerified {
							mfaToken, _ := c.TokenManager.GenerateMFAPendingToken(userID, claims.Username, clientID)
							c.setMfaCookie(ctx, mfaToken)
							c.redirectToOAuthLogin(ctx, "/oauth/login/mfa", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
							return
						}
					}
				}
			}
		}
	}

	// Check if user has previously granted consent to this client
	hasConsent, err := c.OAuthService.HasValidConsent(userID, clientID)
	if err != nil {
		c.renderError(ctx, http.StatusInternalServerError, "Error Interno", "No se pudo verificar el consentimiento del usuario.")
		return
	}

	// If no consent exists, redirect to consent page
	if !hasConsent {
		c.redirectToConsentPage(ctx, clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	// 2. Generar Authorization Code (con soporte PKCE y OIDC scope/nonce)
	mfaCompleted := claims.MfaVerified
	code, err := c.OAuthService.GenerateAuthorizationCodeWithOIDC(
		userID,
		clientID,
		redirectURI,
		codeChallenge,
		codeChallengeMethod,
		ctx.Query("scope"),
		ctx.Query("nonce"),
		mfaCompleted,
	)
	if err != nil {
		// Por seguridad, si el redirectURI no es válido según BD, no redirigir
		if err.Error() == "redirect_uri no coincide con la registrada" {
			ctx.String(http.StatusBadRequest, "Redirect URI inválida")
			return
		}
		// Redirigir con error a la URI validada
		errRedirect := fmt.Sprintf("%s?error=server_error&state=%s", redirectURI, url.QueryEscape(state))
		ctx.Redirect(http.StatusFound, errRedirect)
		return
	}

	// 3. Redirigir de vuelta a la aplicación cliente con el código
	finalRedirect := fmt.Sprintf("%s?code=%s&state=%s", redirectURI, url.QueryEscape(code), url.QueryEscape(state))
	ctx.Redirect(http.StatusFound, finalRedirect)
}

// TokenEndpoint maneja POST y OPTIONS /oauth/token (RFC 6749, RFC 7636)
func (c *OAuthController) TokenEndpoint(ctx *gin.Context) {
	// Soporte CORS para clientes SPA
	ctx.Header("Access-Control-Allow-Origin", "*")
	ctx.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	ctx.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")

	if ctx.Request.Method == http.MethodOptions {
		ctx.AbortWithStatus(http.StatusNoContent)
		return
	}

	// Directivas de no almacenamiento en caché conforme a RFC 6749
	ctx.Header("Cache-Control", "no-store")
	ctx.Header("Pragma", "no-cache")

	// Soporta tanto Form Data como JSON
	var req struct {
		ClientID     string `json:"client_id" form:"client_id"`
		ClientSecret string `json:"client_secret" form:"client_secret"`
		Code         string `json:"code" form:"code"`
		GrantType    string `json:"grant_type" form:"grant_type"`
		RedirectURI  string `json:"redirect_uri" form:"redirect_uri"`
		CodeVerifier string `json:"code_verifier" form:"code_verifier"`
		Scope        string `json:"scope" form:"scope"`
	}

	if err := ctx.ShouldBind(&req); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	// Soporte client_secret_basic (RFC 6749): si client_id o client_secret faltan en el cuerpo,
	// intentar extraerlos del encabezado Authorization: Basic <base64(client_id:client_secret)>
	if basicUser, basicPass, ok := ctx.Request.BasicAuth(); ok {
		if unescapedUser, err := url.QueryUnescape(basicUser); err == nil {
			basicUser = unescapedUser
		}
		if unescapedPass, err := url.QueryUnescape(basicPass); err == nil {
			basicPass = unescapedPass
		}
		if req.ClientID == "" {
			req.ClientID = basicUser
		}
		if req.ClientSecret == "" {
			req.ClientSecret = basicPass
		}
	}

	switch req.GrantType {
	case "authorization_code":
		if req.ClientID == "" || req.Code == "" {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}

		// Intercambiar código por Token validando client, secret, redirect_uri y PKCE code_verifier
		exchanged, err := c.OAuthService.ExchangeCodeForTokenWithOIDC(req.ClientID, req.ClientSecret, req.Code, req.RedirectURI, req.CodeVerifier)
		if err != nil {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant", "error_description": err.Error()})
			return
		}
		userID := exchanged.UserID
		mfaCompleted := exchanged.MfaCompleted

		// El token final se genera emulando un login completo (incluyendo roles para ese client_id)
		// Para ello utilizamos CompleteLoginWithMfa (que simplemente expide un token JWT para el usuario en la app)
		response, err := c.UserService.CompleteLoginWithMfa(userID, req.ClientID, mfaCompleted, ctx.ClientIP(), ctx.GetHeader("User-Agent"))
		if err != nil {
			log.Printf("⚠️ [OAuth Token] Error al completar autenticación para usuario %d en app %s: %v", userID, req.ClientID, err)
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant", "error_description": "Error al completar la autenticación"})
			return
		}

		tokenPayload := gin.H{
			"access_token": response.AccessToken,
			"token_type":   "Bearer",
			"expires_in":   response.ExpiresIn,
		}

		effectiveScope := strings.TrimSpace(exchanged.Scope)
		if effectiveScope == "" {
			effectiveScope = strings.TrimSpace(req.Scope)
		}
		if effectiveScope != "" {
			tokenPayload["scope"] = effectiveScope
		}

		// Emisión opcional de id_token conforme a OpenID Connect Core 1.0 cuando scope incluye "openid"
		if hasOIDCScope(effectiveScope, "openid") && c.TokenManager != nil {
			idToken, idErr := c.buildOIDCIDToken(userID, req.ClientID, response.AccessToken, response.ExpiresIn, mfaCompleted, exchanged.Nonce)
			if idErr != nil {
				log.Printf("⚠️ [OAuth Token] Error al generar id_token para usuario %d en app %s: %v", userID, req.ClientID, idErr)
				ctx.JSON(http.StatusInternalServerError, gin.H{"error": "server_error", "error_description": "Error al generar id_token"})
				return
			}
			tokenPayload["id_token"] = idToken
		}

		ctx.JSON(http.StatusOK, tokenPayload)

	case "client_credentials":
		if req.ClientID == "" || req.ClientSecret == "" {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client", "error_description": "client_id y client_secret son requeridos"})
			return
		}

		app, err := c.OAuthService.AuthenticateClientCredentials(req.ClientID, req.ClientSecret)
		if err != nil {
			ctx.Header("WWW-Authenticate", `Basic realm="peak-auth"`)
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_client", "error_description": err.Error()})
			return
		}

		// Scopes solicitados o rol de servicio predeterminado
		var scopes []string
		if strings.TrimSpace(req.Scope) != "" {
			scopes = strings.Fields(req.Scope)
		} else {
			scopes = []string{"service"}
		}

		// Duración estándar para token M2M (1 hora)
		duration := 1 * time.Hour
		token, err := c.TokenManager.GenerateClientCredentialsToken(app.AppID, scopes, duration)
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": "server_error", "error_description": "Error al generar access token M2M"})
			return
		}

		resp := gin.H{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   int(duration.Seconds()),
		}
		if req.Scope != "" {
			resp["scope"] = strings.Join(scopes, " ")
		}

		ctx.JSON(http.StatusOK, resp)

	default:
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_grant_type"})
		return
	}
}

func hasOIDCScope(scopeStr, target string) bool {
	for _, s := range strings.Fields(scopeStr) {
		if s == target {
			return true
		}
	}
	return false
}

func (c *OAuthController) buildOIDCIDToken(userID uint, clientID, accessToken string, expiresIn int, mfaCompleted bool, nonce string) (string, error) {
	duration := time.Duration(expiresIn) * time.Second
	if duration <= 0 {
		duration = time.Hour
	}

	username := ""
	authzVersion := uint(0)
	var profile *auth.TokenProfile

	if parsedClaims, err := c.TokenManager.VerifyToken(accessToken); err == nil && parsedClaims != nil {
		username = parsedClaims.Username
		authzVersion = parsedClaims.AuthzVersion
		profile = &auth.TokenProfile{
			Email:   parsedClaims.Email,
			Name:    parsedClaims.Name,
			Picture: parsedClaims.Picture,
		}
	}

	if c.UserService != nil {
		if user, err := c.UserService.FindVerifiedUserByID(userID); err == nil && user != nil {
			username = user.Email
			authzVersion = user.AuthzVersion
			fullName := strings.TrimSpace(user.Profile.FirstName + " " + user.Profile.LastName)
			profile = &auth.TokenProfile{
				Email:   user.Email,
				Name:    fullName,
				Picture: user.Profile.AvatarURL,
			}
		}
	}

	return c.TokenManager.GenerateIDToken(userID, username, clientID, duration, profile, nonce, accessToken, mfaCompleted, authzVersion)
}

// UserInfoEndpoint implementa OIDC Core 1.0 §5.3 (GET/POST /oauth/userinfo).
// Valida el Bearer access_token de usuario, comprueba el estado de revocación en tiempo real y retorna los claims OIDC estándar.
func (c *OAuthController) UserInfoEndpoint(ctx *gin.Context) {
	ctx.Header("Access-Control-Allow-Origin", "*")
	ctx.Header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	ctx.Header("Access-Control-Allow-Headers", "Authorization, Content-Type")

	if ctx.Request.Method == http.MethodOptions {
		ctx.AbortWithStatus(http.StatusNoContent)
		return
	}

	ctx.Header("Cache-Control", "no-store")
	ctx.Header("Pragma", "no-cache")

	rawToken := ""
	authHeader := ctx.GetHeader("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		rawToken = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	} else if ctx.Request.Method == http.MethodPost {
		rawToken = strings.TrimSpace(ctx.PostForm("access_token"))
	}

	if rawToken == "" || c.TokenManager == nil {
		ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Access token requerido"`)
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Access token requerido"})
		return
	}

	claims, err := c.TokenManager.VerifyToken(rawToken)
	if err != nil || claims == nil || claims.TokenType != "access" || claims.GrantType == "client_credentials" {
		ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Access token inválido o expirado"`)
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Access token inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Subject de usuario inválido"`)
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Subject de usuario inválido"})
		return
	}

	email := claims.Email
	if email == "" {
		email = claims.Username
	}
	fullName := claims.Name
	givenName := ""
	familyName := ""
	picture := claims.Picture

	if c.UserService != nil {
		user, uErr := c.UserService.FindVerifiedUserByID(userID)
		if uErr != nil || user == nil || !user.IsActive || !user.IsVerified {
			ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Cuenta de usuario inactiva o revocada"`)
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Cuenta de usuario inactiva o revocada"})
			return
		}
		if user.PasswordChangedAt != nil && claims.IssuedAt != nil && claims.IssuedAt.Time.Before(*user.PasswordChangedAt) {
			ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Sesión invalidada por cambio de contraseña"`)
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Sesión invalidada por cambio de contraseña"})
			return
		}
		if claims.AuthzVersion != user.AuthzVersion {
			ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Sesión revocada"`)
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Sesión revocada"})
			return
		}
		if user.Email != "" {
			email = user.Email
		}
		givenName = strings.TrimSpace(user.Profile.FirstName)
		familyName = strings.TrimSpace(user.Profile.LastName)
		if joined := strings.TrimSpace(givenName + " " + familyName); joined != "" {
			fullName = joined
		}
		if user.Profile.AvatarURL != "" {
			picture = user.Profile.AvatarURL
		}
	}

	resp := gin.H{
		"sub":                claims.Subject,
		"email":              email,
		"email_verified":     true,
		"preferred_username": email,
		"aud":                claims.AppID,
		"roles":              claims.Roles,
	}
	if fullName != "" {
		resp["name"] = fullName
	}
	if givenName != "" {
		resp["given_name"] = givenName
	}
	if familyName != "" {
		resp["family_name"] = familyName
	}
	if picture != "" {
		resp["picture"] = picture
	}

	ctx.JSON(http.StatusOK, resp)
}

func (c *OAuthController) getThemeData(clientID string) gin.H {
	data := gin.H{
		"ThemeColors":    (*util.ThemeColors)(nil),
		"AppName":        clientID,
		"AppDescription": "",
		"AppLogo":        "",
		"FaviconURL":     "",
		"CustomTitle":    "",
		"CustomSubtitle": "",
		"TermsURL":       "",
		"PrivacyURL":     "",
	}
	if c.AppService == nil || clientID == "" {
		return data
	}
	app, err := c.AppService.GetAppDetails(clientID)
	if err != nil {
		return data
	}
	data["AppName"] = app.Name
	data["AppDescription"] = app.Description
	if app.Theme != nil {
		if app.Theme.PrimaryColor != "" {
			data["ThemeColors"] = util.ResolveThemeColors(app.Theme.PrimaryColor)
		}
		data["AppLogo"] = app.Theme.LogoURL
		data["FaviconURL"] = app.Theme.FaviconURL
		data["CustomTitle"] = app.Theme.CustomTitle
		data["CustomSubtitle"] = app.Theme.CustomSubtitle
		data["TermsURL"] = app.Theme.TermsURL
		data["PrivacyURL"] = app.Theme.PrivacyURL
	}
	return data
}

func (c *OAuthController) isRegistrationAllowed(clientID string) bool {
	if c.AppService == nil || c.RuleService == nil || clientID == "" {
		return false
	}
	app, err := c.AppService.GetAppDetails(clientID)
	if err != nil || !app.IsActive {
		return false
	}
	rules, err := c.RuleService.FindRulesByAppID(app.ID)
	if err != nil {
		return false
	}
	for _, r := range rules {
		if r.Code == util.REGISTRATION_POLICY {
			policy, err := util.ParseRegistrationPolicy(r.Value)
			if err == nil && policy != nil && policy.Mode == "public" {
				return true
			}
		}
	}
	return false
}

// GetPublicLogin renderiza la vista pública de login para el flujo OAuth2
func (c *OAuthController) GetPublicLogin(ctx *gin.Context) {
	clientID := ctx.Query("client_id")
	redirectURI := ctx.Query("redirect_uri")
	state := ctx.Query("state")
	codeChallenge := ctx.Query("code_challenge")
	codeChallengeMethod := ctx.Query("code_challenge_method")

	if clientID == "" || redirectURI == "" {
		ctx.String(http.StatusBadRequest, "Parámetros inválidos")
		return
	}

	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	csrf, _ := ctx.Get("csrf_token")
	themeData := c.getThemeData(clientID)
	viewData := gin.H{
		"ClientID":            clientID,
		"RedirectURI":         redirectURI,
		"State":               state,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
		"Scope":               ctx.Query("scope"),
		"Nonce":               ctx.Query("nonce"),
		"CSRFToken":           csrf,
		"Error":               ctx.Query("error"),
		"AllowRegistration":   c.isRegistrationAllowed(clientID),
	}
	if c.BrokerService != nil {
		viewData["GoogleEnabled"] = c.BrokerService.IsProviderConfigured("google")
		viewData["GitHubEnabled"] = c.BrokerService.IsProviderConfigured("github")
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_login.html", viewData)
}

// GetPublicRegister renderiza la vista pública de auto-registro para el flujo OAuth2
func (c *OAuthController) GetPublicRegister(ctx *gin.Context) {
	clientID := ctx.Query("client_id")
	redirectURI := ctx.Query("redirect_uri")
	state := ctx.Query("state")
	codeChallenge := ctx.Query("code_challenge")
	codeChallengeMethod := ctx.Query("code_challenge_method")

	if clientID == "" || redirectURI == "" {
		ctx.String(http.StatusBadRequest, "Parámetros inválidos")
		return
	}

	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	if !c.isRegistrationAllowed(clientID) {
		loginURL := fmt.Sprintf("/oauth/login?client_id=%s&redirect_uri=%s&state=%s&error=%s",
			url.QueryEscape(clientID), url.QueryEscape(redirectURI), url.QueryEscape(state),
			url.QueryEscape("El auto-registro público no está habilitado para esta aplicación"))
		if codeChallenge != "" {
			loginURL += fmt.Sprintf("&code_challenge=%s&code_challenge_method=%s",
				url.QueryEscape(codeChallenge), url.QueryEscape(codeChallengeMethod))
		}
		ctx.Redirect(http.StatusSeeOther, loginURL)
		return
	}

	csrf, _ := ctx.Get("csrf_token")
	themeData := c.getThemeData(clientID)
	viewData := gin.H{
		"ClientID":            clientID,
		"RedirectURI":         redirectURI,
		"State":               state,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
		"Scope":               ctx.Query("scope"),
		"Nonce":               ctx.Query("nonce"),
		"CSRFToken":           csrf,
		"Error":               ctx.Query("error"),
	}
	if c.BrokerService != nil {
		viewData["GoogleEnabled"] = c.BrokerService.IsProviderConfigured("google")
		viewData["GitHubEnabled"] = c.BrokerService.IsProviderConfigured("github")
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_register.html", viewData)
}

// PostPublicRegister procesa el auto-registro público desde la interfaz web
func (c *OAuthController) PostPublicRegister(ctx *gin.Context) {
	clientID := ctx.PostForm("client_id")
	redirectURI := ctx.PostForm("redirect_uri")
	state := ctx.PostForm("state")
	codeChallenge := ctx.PostForm("code_challenge")
	codeChallengeMethod := ctx.PostForm("code_challenge_method")

	firstName := strings.TrimSpace(ctx.PostForm("first_name"))
	lastName := strings.TrimSpace(ctx.PostForm("last_name"))
	email := strings.TrimSpace(ctx.PostForm("email"))
	password := ctx.PostForm("password")
	confirmPassword := ctx.PostForm("confirm_password")

	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	themeData := c.getThemeData(clientID)
	renderRegisterError := func(errMsg string) {
		csrf, _ := ctx.Get("csrf_token")
		viewData := gin.H{
			"ClientID":            clientID,
			"RedirectURI":         redirectURI,
			"State":               state,
			"CodeChallenge":       codeChallenge,
			"CodeChallengeMethod": codeChallengeMethod,
			"CSRFToken":           csrf,
			"Error":               errMsg,
			"FirstName":           firstName,
			"LastName":            lastName,
			"Email":               email,
		}
		if c.BrokerService != nil {
			viewData["GoogleEnabled"] = c.BrokerService.IsProviderConfigured("google")
			viewData["GitHubEnabled"] = c.BrokerService.IsProviderConfigured("github")
		}
		for k, v := range themeData {
			viewData[k] = v
		}
		ctx.HTML(http.StatusBadRequest, "oauth_register.html", viewData)
	}

	if !c.isRegistrationAllowed(clientID) {
		renderRegisterError("El registro no está habilitado para esta aplicación")
		return
	}

	if ok, err := util.VerifyTurnstileToken(ctx.PostForm("cf-turnstile-response"), ctx.ClientIP()); err != nil || !ok {
		renderRegisterError("Por favor, completá la verificación de seguridad e intentá nuevamente.")
		return
	}

	if firstName == "" || lastName == "" || email == "" || password == "" {
		renderRegisterError("Todos los campos marcados son obligatorios")
		return
	}

	if password != confirmPassword {
		renderRegisterError("Las contraseñas no coinciden")
		return
	}

	req := request.RegisterRequest{
		Username:  email,
		Email:     email,
		AppID:     clientID,
		Password:  password,
		FirstName: firstName,
		LastName:  lastName,
	}

	user, err := c.UserService.Register(req)
	if err != nil {
		renderRegisterError(err.Error())
		return
	}

	// Si no requiere verificación, iniciamos sesión automáticamente y completamos el flujo OAuth hacia la app cliente
	webhook.Emit(webhook.EventUserCreated, user.Email, map[string]interface{}{
		"user_id": user.ID,
		"email":   user.Email,
		"app_id":  clientID,
		"source":  "oauth_register",
	})
	if user.IsVerified {
		if err := c.setSSOSessionCookie(ctx, user.ID, user.Email, false, user.AuthzVersion); err != nil {
			c.renderError(ctx, http.StatusInternalServerError, "Error de Servidor", "No se pudo generar la sesión SSO.")
			return
		}

		authURL := fmt.Sprintf("/oauth/authorize?client_id=%s&redirect_uri=%s&response_type=code&state=%s",
			url.QueryEscape(clientID), url.QueryEscape(redirectURI), url.QueryEscape(state))
		if codeChallenge != "" {
			authURL += fmt.Sprintf("&code_challenge=%s&code_challenge_method=%s",
				url.QueryEscape(codeChallenge), url.QueryEscape(codeChallengeMethod))
		}
		ctx.Redirect(http.StatusSeeOther, authURL)
		return
	}

	// Si requiere verificación por email, mostramos pantalla de confirmación informándole que revise su correo
	csrf, _ := ctx.Get("csrf_token")
	viewData := gin.H{
		"ClientID":            clientID,
		"RedirectURI":         redirectURI,
		"State":               state,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
		"Scope":               ctx.Query("scope"),
		"Nonce":               ctx.Query("nonce"),
		"CSRFToken":           csrf,
		"Success":             true,
		"RequireVerification": true,
		"Email":               email,
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_register.html", viewData)
}

// PostPublicLogin procesa las credenciales públicas de login
func (c *OAuthController) PostPublicLogin(ctx *gin.Context) {
	clientID := ctx.PostForm("client_id")
	redirectURI := ctx.PostForm("redirect_uri")
	state := ctx.PostForm("state")
	email := ctx.PostForm("email")
	password := ctx.PostForm("password")
	codeChallenge := ctx.PostForm("code_challenge")
	codeChallengeMethod := ctx.PostForm("code_challenge_method")

	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	redirectWithError := func(errMsg string) {
		redirectURL := url.URL{Path: "/oauth/login"}
		query := redirectURL.Query()
		query.Set("client_id", clientID)
		query.Set("redirect_uri", redirectURI)
		query.Set("state", state)
		query.Set("error", errMsg)
		if codeChallenge != "" {
			query.Set("code_challenge", codeChallenge)
			query.Set("code_challenge_method", codeChallengeMethod)
		}
		redirectURL.RawQuery = query.Encode()
		ctx.Redirect(http.StatusSeeOther, redirectURL.String())
	}

	if ok, err := util.VerifyTurnstileToken(ctx.PostForm("cf-turnstile-response"), ctx.ClientIP()); err != nil || !ok {
		redirectWithError("Por favor, completá la verificación de seguridad e intentá nuevamente.")
		return
	}

	// Usamos Login (para usuarios finales) en lugar de AdminLogin
	response, err := c.UserService.Login(request.LoginRequest{
		Email:     email,
		Password:  password,
		IPAddress: ctx.ClientIP(),
		UserAgent: ctx.GetHeader("User-Agent"),
	}, clientID)

	if err != nil {
		userErrMsg := "Credenciales inválidas"
		if strings.Contains(strings.ToLower(err.Error()), "inactiva") || strings.Contains(strings.ToLower(err.Error()), "bloqueada") {
			userErrMsg = err.Error()
		}
		redirectWithError(userErrMsg)
		return
	}

	if response.PasswordChangeRequired {
		ctx.SetSameSite(http.SameSiteStrictMode)
		ctx.SetCookie(
			"reset_token",
			response.PasswordResetToken,
			1800,
			"/reset-password",
			"",
			util.IsProduction(),
			true,
		)
		redirectURL := url.URL{Path: "/reset-password"}
		query := redirectURL.Query()
		query.Set("required", "true")
		query.Set("client_id", clientID)
		query.Set("redirect_uri", redirectURI)
		query.Set("state", state)
		if codeChallenge != "" {
			query.Set("code_challenge", codeChallenge)
			query.Set("code_challenge_method", codeChallengeMethod)
		}
		redirectURL.RawQuery = query.Encode()
		ctx.Redirect(http.StatusSeeOther, redirectURL.String())
		return
	}

	if response.MfaRequired {
		c.setMfaCookie(ctx, response.MfaToken)
		targetURL := "/oauth/login/mfa"
		if response.MfaSetupRequired {
			targetURL = "/oauth/login/mfa/setup"
		}
		url := url.URL{Path: targetURL}
		query := url.Query()
		query.Set("client_id", clientID)
		query.Set("redirect_uri", redirectURI)
		query.Set("state", state)
		if codeChallenge != "" {
			query.Set("code_challenge", codeChallenge)
			query.Set("code_challenge_method", codeChallengeMethod)
		}
		url.RawQuery = query.Encode()
		ctx.Redirect(http.StatusSeeOther, url.String())
		return
	}

	// Login exitoso sin MFA. Separación de cookie: emitir sesión interactiva SSO para Peak Auth (M4)
	claims, err := c.TokenManager.VerifyToken(response.AccessToken)
	if err != nil || claims == nil {
		c.renderError(ctx, http.StatusInternalServerError, "Error de Servidor", "No se pudo iniciar la sesión SSO.")
		return
	}
	uid, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		c.renderError(ctx, http.StatusInternalServerError, "Error de Servidor", "Identificador de usuario inválido.")
		return
	}
	if err := c.setSSOSessionCookie(ctx, uid, claims.Username, false, claims.AuthzVersion); err != nil {
		c.renderError(ctx, http.StatusInternalServerError, "Error de Servidor", "No se pudo generar la sesión SSO.")
		return
	}

	authURL := fmt.Sprintf("/oauth/authorize?client_id=%s&redirect_uri=%s&response_type=code&state=%s",
		url.QueryEscape(clientID), url.QueryEscape(redirectURI), url.QueryEscape(state))
	if codeChallenge != "" {
		authURL += fmt.Sprintf("&code_challenge=%s&code_challenge_method=%s",
			url.QueryEscape(codeChallenge), url.QueryEscape(codeChallengeMethod))
	}
	if scope := ctx.PostForm("scope"); scope != "" {
		authURL += "&scope=" + url.QueryEscape(scope)
	}
	if nonce := ctx.PostForm("nonce"); nonce != "" {
		authURL += "&nonce=" + url.QueryEscape(nonce)
	}
	ctx.Redirect(http.StatusSeeOther, authURL)
}

// GetPublicLoginMfa renderiza la vista de verificación MFA pública
func (c *OAuthController) GetPublicLoginMfa(ctx *gin.Context) {
	mfaToken := c.extractMfaToken(ctx)
	if mfaToken == "" {
		ctx.Redirect(http.StatusSeeOther, "/oauth/login?error="+url.QueryEscape("Acceso no autorizado o sesión MFA expirada"))
		return
	}

	csrf, _ := ctx.Get("csrf_token")
	clientID := ctx.Query("client_id")
	themeData := c.getThemeData(clientID)
	viewData := gin.H{
		"MfaToken":    mfaToken,
		"ClientID":    clientID,
		"RedirectURI": ctx.Query("redirect_uri"),
		"State":       ctx.Query("state"),
		"CSRFToken":   csrf,
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_login_mfa.html", viewData)
}

// GetPublicLoginMfaSetup renderiza la vista de setup MFA forzoso pública
func (c *OAuthController) GetPublicLoginMfaSetup(ctx *gin.Context) {
	mfaToken := c.extractMfaToken(ctx)
	if mfaToken == "" {
		ctx.Redirect(http.StatusSeeOther, "/oauth/login?error="+url.QueryEscape("Acceso no autorizado o sesión MFA expirada"))
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err == nil {
		if userID, err := parseUserIDFromSubject(claims.Subject); err == nil {
			if c.MfaService.IsMfaEnabled(userID) {
				ctx.Redirect(http.StatusSeeOther, fmt.Sprintf("/oauth/login/mfa?client_id=%s&redirect_uri=%s&state=%s",
					url.QueryEscape(ctx.Query("client_id")), url.QueryEscape(ctx.Query("redirect_uri")), url.QueryEscape(ctx.Query("state"))))
				return
			}
		}
	}

	csrf, _ := ctx.Get("csrf_token")
	clientID := ctx.Query("client_id")
	themeData := c.getThemeData(clientID)
	viewData := gin.H{
		"MfaToken":    mfaToken,
		"ClientID":    clientID,
		"RedirectURI": ctx.Query("redirect_uri"),
		"State":       ctx.Query("state"),
		"CSRFToken":   csrf,
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_login_mfa_setup.html", viewData)
}

// PostPublicLoginMfaTotp valida TOTP y establece la cookie de sesión SSO HttpOnly
func (c *OAuthController) PostPublicLoginMfaTotp(ctx *gin.Context) {
	var req struct {
		MfaToken string `json:"mfa_token"`
		Code     string `json:"code" binding:"required"`
	}
	if err := ctx.ShouldBindJSON(&req); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "Código requerido"})
		return
	}

	mfaToken := req.MfaToken
	if mfaToken == "" {
		mfaToken = c.extractMfaToken(ctx)
	}
	if mfaToken == "" {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Sesión MFA expirada o no encontrada"})
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido"})
		return
	}

	// Create a unique key for this MFA token to track attempts
	tokenKey := mfaChallengeKey("oauth_mfa", userID, claims.ID, claims.Subject)

	// Check if token is already locked
	if service.IsApiMfaTokenLocked(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
		return
	}

	// Check if token has already been consumed (replay prevention)
	if service.IsApiMfaTokenConsumed(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	if err := c.MfaService.ValidateTOTPCode(userID, req.Code); err != nil {
		// Record failed attempt and check if token should be locked
		if lockErr := service.RecordApiMfaFailedAttempt(tokenKey, userID); lockErr != nil {
			// Token is now locked due to excessive failures
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
			return
		}
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Código incorrecto"})
		return
	}

	// Consume the MFA token to prevent replay attacks
	if err := service.ConsumeApiMfaToken(tokenKey, userID); err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	// Fetch user to get current authz_version
	user, err := c.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo verificar el usuario"})
		return
	}

	if err := c.setSSOSessionCookie(ctx, userID, claims.Username, true, user.AuthzVersion); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo generar sesión SSO"})
		return
	}

	c.clearMfaCookie(ctx)

	ctx.JSON(http.StatusOK, gin.H{"success": true})
}

// PostPublicLoginMfaRecovery valida código de recuperación y establece la cookie de sesión SSO HttpOnly
func (c *OAuthController) PostPublicLoginMfaRecovery(ctx *gin.Context) {
	var req struct {
		MfaToken string `json:"mfa_token"`
		Code     string `json:"code" binding:"required"`
	}
	if err := ctx.ShouldBindJSON(&req); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "Código de recuperación requerido"})
		return
	}

	mfaToken := req.MfaToken
	if mfaToken == "" {
		mfaToken = c.extractMfaToken(ctx)
	}
	if mfaToken == "" {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Sesión MFA expirada o no encontrada"})
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido"})
		return
	}

	// Create a unique key for this MFA token to track attempts
	tokenKey := mfaChallengeKey("oauth_mfa", userID, claims.ID, claims.Subject)

	// Check if token is already locked
	if service.IsApiMfaTokenLocked(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
		return
	}

	// Check if token has already been consumed (replay prevention)
	if service.IsApiMfaTokenConsumed(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	if err := c.MfaService.ValidateRecoveryCode(userID, req.Code); err != nil {
		// Record failed attempt and check if token should be locked
		if lockErr := service.RecordApiMfaFailedAttempt(tokenKey, userID); lockErr != nil {
			// Token is now locked due to excessive failures
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
			return
		}
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Código de recuperación inválido"})
		return
	}

	// Consume the MFA token to prevent replay attacks
	if err := service.ConsumeApiMfaToken(tokenKey, userID); err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	// Fetch user to get current authz_version
	user, err := c.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo verificar el usuario"})
		return
	}

	if err := c.setSSOSessionCookie(ctx, userID, claims.Username, true, user.AuthzVersion); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo generar sesión SSO"})
		return
	}

	c.clearMfaCookie(ctx)

	ctx.JSON(http.StatusOK, gin.H{"success": true})
}

// PostPublicLoginMfaWebAuthnFinish valida el desafío WebAuthn y establece la sesión SSO HttpOnly
func (c *OAuthController) PostPublicLoginMfaWebAuthnFinish(ctx *gin.Context) {
	var req struct {
		MfaToken string `json:"mfa_token"`
	}
	_ = ctx.ShouldBindBodyWithJSON(&req)

	mfaToken := req.MfaToken
	if mfaToken == "" {
		mfaToken = c.extractMfaToken(ctx)
	}
	if mfaToken == "" {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "mfa_token requerido"})
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido"})
		return
	}

	// Create a unique key for this MFA token to track attempts
	tokenKey := mfaChallengeKey("oauth_mfa", userID, claims.ID, claims.Subject)

	// Check if token is already locked
	if service.IsApiMfaTokenLocked(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
		return
	}

	// Check if token has already been consumed (replay prevention)
	if service.IsApiMfaTokenConsumed(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	sessionKey := fmt.Sprintf("wa_login_%s", mfaToken)
	// Atomically retrieve and delete the session to prevent replay attacks
	sessionData, exists := service.GetAndDeleteWebAuthnSession(sessionKey)
	if !exists {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "Sesión WebAuthn expirada o no encontrada"})
		return
	}

	if err := c.MfaService.FinishWebAuthnLogin(userID, sessionData, ctx.Request); err != nil {
		// Record failed attempt and check if token should be locked
		if lockErr := service.RecordApiMfaFailedAttempt(tokenKey, userID); lockErr != nil {
			// Token is now locked due to excessive failures
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
			return
		}
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	// Consume the MFA token to prevent replay attacks
	if err := service.ConsumeApiMfaToken(tokenKey, userID); err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	// Fetch user to get current authz_version
	user, err := c.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo verificar el usuario"})
		return
	}

	if err := c.setSSOSessionCookie(ctx, userID, claims.Username, true, user.AuthzVersion); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo generar sesión SSO"})
		return
	}

	c.clearMfaCookie(ctx)

	ctx.JSON(http.StatusOK, gin.H{"success": true})
}

// PostPublicLoginMfaSetupVerify activa TOTP en el setup obligatorio y establece la sesión SSO
func (c *OAuthController) PostPublicLoginMfaSetupVerify(ctx *gin.Context) {
	var req struct {
		MfaToken string `json:"mfa_token"`
		Code     string `json:"code" binding:"required"`
	}
	if err := ctx.ShouldBindJSON(&req); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "Código requerido"})
		return
	}

	mfaToken := req.MfaToken
	if mfaToken == "" {
		mfaToken = c.extractMfaToken(ctx)
	}
	if mfaToken == "" {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Sesión MFA requerida"})
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token inválido"})
		return
	}

	if c.MfaService.IsMfaEnabled(userID) {
		ctx.JSON(http.StatusForbidden, gin.H{"error": "El usuario ya tiene MFA configurado"})
		return
	}

	// Create a unique key for this MFA token to track attempts
	tokenKey := mfaChallengeKey("oauth_mfa_setup", userID, claims.ID, claims.Subject)

	// Check if token is already locked
	if service.IsApiMfaTokenLocked(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
		return
	}

	// Check if token has already been consumed (replay prevention)
	if service.IsApiMfaTokenConsumed(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	recoveryCodes, err := c.MfaService.VerifyAndActivateTOTP(userID, req.Code)
	if err != nil {
		// Record failed attempt and check if token should be locked
		if lockErr := service.RecordApiMfaFailedAttempt(tokenKey, userID); lockErr != nil {
			// Token is now locked due to excessive failures
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
			return
		}
		ctx.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Consume the MFA token to prevent replay attacks
	if err := service.ConsumeApiMfaToken(tokenKey, userID); err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	// Fetch user to get current authz_version
	user, err := c.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo verificar el usuario"})
		return
	}

	if err := c.setSSOSessionCookie(ctx, userID, claims.Username, true, user.AuthzVersion); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo generar sesión SSO"})
		return
	}

	c.clearMfaCookie(ctx)

	ctx.JSON(http.StatusOK, gin.H{
		"message":        "MFA activado con éxito",
		"recovery_codes": recoveryCodes,
		"success":        true,
	})
}

// PostPublicLoginMfaSetupWebAuthnFinish activa WebAuthn en el setup obligatorio y establece la sesión SSO
func (c *OAuthController) PostPublicLoginMfaSetupWebAuthnFinish(ctx *gin.Context) {
	var req struct {
		MfaToken string `json:"mfa_token"`
	}
	_ = ctx.ShouldBindBodyWithJSON(&req)

	mfaToken := req.MfaToken
	if mfaToken == "" {
		mfaToken = c.extractMfaToken(ctx)
	}
	if mfaToken == "" {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "mfa_token requerido"})
		return
	}

	claims, err := c.TokenManager.VerifyMFAPendingToken(mfaToken, "")
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido o expirado"})
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA inválido"})
		return
	}

	if c.MfaService.IsMfaEnabled(userID) {
		ctx.JSON(http.StatusForbidden, gin.H{"error": "El usuario ya tiene MFA configurado"})
		return
	}

	// Create a unique key for this MFA token to track attempts
	tokenKey := mfaChallengeKey("oauth_mfa_setup", userID, claims.ID, claims.Subject)

	// Check if token is already locked
	if service.IsApiMfaTokenLocked(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
		return
	}

	// Check if token has already been consumed (replay prevention)
	if service.IsApiMfaTokenConsumed(tokenKey) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	sessionKey := fmt.Sprintf("wa_reg_%s", mfaToken)
	// Atomically retrieve and delete the session to prevent replay attacks
	sessionData, exists := service.GetAndDeleteWebAuthnSession(sessionKey)
	if !exists {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "Sesión WebAuthn expirada o no encontrada"})
		return
	}

	if err := c.MfaService.FinishWebAuthnRegistration(userID, sessionData, ctx.Request); err != nil {
		// Record failed attempt and check if token should be locked
		if lockErr := service.RecordApiMfaFailedAttempt(tokenKey, userID); lockErr != nil {
			// Token is now locked due to excessive failures
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Demasiados intentos fallidos. Inicie sesión nuevamente"})
			return
		}
		// Distinguish between client validation errors and internal errors
		if errors.Is(err, service.ErrWebAuthnValidation) {
			// Client validation error - return fixed message without internal details
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "Registro WebAuthn inválido"})
			return
		}
		// Internal error - log details server-side, return generic message to client
		internalErrorJSON(ctx, "FinishWebAuthnRegistration.OAuth", err)
		return
	}

	// Consume the MFA token to prevent replay attacks
	if err := service.ConsumeApiMfaToken(tokenKey, userID); err != nil {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token MFA ya fue utilizado o expirado"})
		return
	}

	// Fetch user to get current authz_version
	user, err := c.UserService.FindVerifiedUserByID(userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo verificar el usuario"})
		return
	}

	if err := c.setSSOSessionCookie(ctx, userID, claims.Username, true, user.AuthzVersion); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": "No se pudo generar sesión SSO"})
		return
	}

	c.clearMfaCookie(ctx)

	ctx.JSON(http.StatusOK, gin.H{
		"message": "Passkey registrada con éxito",
		"success": true,
	})
}

// setSSOSessionCookie emite el token JWT y la cookie central peak_session resolviendo dinámicamente
// la duración configurada en SESSION_POLICY para la aplicación raíz (peak-auth).
func (c *OAuthController) setSSOSessionCookie(ctx *gin.Context, userID uint, username string, mfaVerified bool, authzVersion uint) error {
	duration := time.Duration(util.DefaultTokenExpirationMinutes) * time.Minute
	if c.AppService != nil && c.RuleService != nil {
		app, err := c.AppService.GetAppDetails(util.AppIdPeakAuth)
		if err == nil {
			rules, rerr := c.RuleService.FindRulesByAppID(app.ID)
			if rerr == nil {
				for _, r := range rules {
					if r.Code == "SESSION_POLICY" {
						sess, perr := util.ValidateSessionPolicy(r.Value)
						if perr != nil {
							return fmt.Errorf("política de sesión SSO inválida: %w", perr)
						}
						duration = time.Duration(sess.TokenExpirationMinutes) * time.Minute
						break
					}
				}
			}
		}
	}

	ssoJWT, err := c.TokenManager.GenerateSSOSessionToken(userID, username, duration, mfaVerified, authzVersion)
	if err != nil {
		return fmt.Errorf("no se pudo generar la sesión SSO: %w", err)
	}

	ctx.SetSameSite(http.SameSiteLaxMode)
	ctx.SetCookie("peak_session", ssoJWT, int(duration.Seconds()), "/", "", util.IsProduction(), true)
	return nil
}

// LogoutEndpoint maneja el Federated Logout (Single Logout) de OAuth2/OIDC.
// Borra la cookie de sesión central (peak_session) y redirige al usuario de vuelta a la aplicación tras validar el destino.
func (c *OAuthController) LogoutEndpoint(ctx *gin.Context) {
	ctx.SetSameSite(http.SameSiteLaxMode)
	ctx.SetCookie("peak_session", "", -1, "/", "", util.IsProduction(), true)

	redirectURI := ctx.Query("post_logout_redirect_uri")
	if redirectURI == "" {
		redirectURI = ctx.Query("redirect_uri")
	}
	if redirectURI == "" {
		redirectURI = ctx.PostForm("post_logout_redirect_uri")
	}
	if redirectURI == "" {
		redirectURI = ctx.PostForm("redirect_uri")
	}

	if redirectURI != "" {
		clientID := ctx.Query("client_id")
		if clientID == "" {
			clientID = ctx.PostForm("client_id")
		}

		// Si no se proporcionó client_id explícito, intentar extraerlo desde id_token_hint (OIDC RP-Initiated Logout)
		if clientID == "" {
			idTokenHint := ctx.Query("id_token_hint")
			if idTokenHint == "" {
				idTokenHint = ctx.PostForm("id_token_hint")
			}
			if idTokenHint != "" && c.TokenManager != nil {
				claims, err := c.TokenManager.VerifyToken(idTokenHint)
				if err == nil && claims != nil {
					if claims.AppID != "" {
						clientID = claims.AppID
					} else if len(claims.Audience) > 0 && claims.Audience[0] != "" {
						clientID = claims.Audience[0]
					}
				}
			}
		}

		if clientID == "" {
			c.renderError(ctx, http.StatusBadRequest, "Solicitud Inválida", "client_id es requerido cuando se especifica una URL de redirección.")
			return
		}

		if err := c.OAuthService.ValidateLogoutRedirect(clientID, redirectURI); err != nil {
			c.renderError(ctx, http.StatusBadRequest, "Solicitud No Permitida", "Redirect URI o Client ID inválidos.")
			return
		}

		ctx.Redirect(http.StatusSeeOther, redirectURI)
		return
	}

	ctx.JSON(http.StatusOK, gin.H{"message": "Sesión cerrada correctamente"})
}

// GetConsentPage renders the consent page where users approve or deny authorization
func (c *OAuthController) GetConsentPage(ctx *gin.Context) {
	clientID := ctx.Query("client_id")
	redirectURI := ctx.Query("redirect_uri")
	state := ctx.Query("state")
	codeChallenge := ctx.Query("code_challenge")
	codeChallengeMethod := ctx.Query("code_challenge_method")

	if clientID == "" || redirectURI == "" {
		ctx.String(http.StatusBadRequest, "Parámetros inválidos")
		return
	}

	// Validate client and redirect URI
	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	// Verify user session
	cookie, err := ctx.Cookie("peak_session")
	if err != nil || cookie == "" {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	claims, err := c.TokenManager.VerifySSOSessionToken(cookie)
	if err != nil || claims == nil {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	csrf, _ := ctx.Get("csrf_token")
	themeData := c.getThemeData(clientID)
	viewData := gin.H{
		"ClientID":            clientID,
		"ClientName":          themeData["AppName"],
		"ClientDescription":   themeData["AppDescription"],
		"RedirectURI":         redirectURI,
		"State":               state,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
		"Scope":               ctx.Query("scope"),
		"Nonce":               ctx.Query("nonce"),
		"CSRFToken":           csrf,
		"UserEmail":           claims.Username,
	}
	for k, v := range themeData {
		viewData[k] = v
	}
	ctx.HTML(http.StatusOK, "oauth_consent.html", viewData)
}

// PostConsentApprove handles user approval of authorization
func (c *OAuthController) PostConsentApprove(ctx *gin.Context) {
	clientID := ctx.PostForm("client_id")
	redirectURI := ctx.PostForm("redirect_uri")
	state := ctx.PostForm("state")
	codeChallenge := ctx.PostForm("code_challenge")
	codeChallengeMethod := ctx.PostForm("code_challenge_method")

	if clientID == "" || redirectURI == "" {
		ctx.String(http.StatusBadRequest, "Parámetros inválidos")
		return
	}

	// Validate client and redirect URI
	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	// Verify user session
	cookie, err := ctx.Cookie("peak_session")
	if err != nil || cookie == "" {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	claims, err := c.TokenManager.VerifySSOSessionToken(cookie)
	if err != nil || claims == nil {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	userID, err := parseUserIDFromSubject(claims.Subject)
	if err != nil {
		c.redirectToOAuthLogin(ctx, "/oauth/login", clientID, redirectURI, state, codeChallenge, codeChallengeMethod)
		return
	}

	// Grant consent
	if err := c.OAuthService.GrantConsent(userID, clientID); err != nil {
		c.renderError(ctx, http.StatusInternalServerError, "Error Interno", "No se pudo registrar el consentimiento.")
		return
	}

	// Redirect back to authorize endpoint to complete the flow
	authURL := url.URL{Path: "/oauth/authorize"}
	query := authURL.Query()
	query.Set("client_id", clientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("response_type", "code")
	query.Set("state", state)
	if codeChallenge != "" {
		query.Set("code_challenge", codeChallenge)
		query.Set("code_challenge_method", codeChallengeMethod)
	}
	if scope := ctx.PostForm("scope"); scope != "" {
		query.Set("scope", scope)
	}
	if nonce := ctx.PostForm("nonce"); nonce != "" {
		query.Set("nonce", nonce)
	}
	authURL.RawQuery = query.Encode()
	ctx.Redirect(http.StatusFound, authURL.String())
}

// PostConsentDeny handles user denial of authorization
func (c *OAuthController) PostConsentDeny(ctx *gin.Context) {
	clientID := ctx.PostForm("client_id")
	redirectURI := ctx.PostForm("redirect_uri")
	state := ctx.PostForm("state")

	if clientID == "" || redirectURI == "" {
		ctx.String(http.StatusBadRequest, "Parámetros inválidos")
		return
	}

	// Validate client and redirect URI
	if err := c.OAuthService.ValidateClientRedirect(clientID, redirectURI); err != nil {
		ctx.String(http.StatusBadRequest, "Redirect URI o client_id inválidos")
		return
	}

	// Redirect back to client with access_denied error
	errRedirect := fmt.Sprintf("%s?error=access_denied&error_description=%s&state=%s",
		redirectURI,
		url.QueryEscape("El usuario denegó la autorización"),
		url.QueryEscape(state))
	ctx.Redirect(http.StatusFound, errRedirect)
}

func (c *OAuthController) redirectToConsentPage(ctx *gin.Context, clientID, redirectURI, state, codeChallenge, codeChallengeMethod string) {
	redirectURL := url.URL{Path: "/oauth/consent"}
	query := redirectURL.Query()
	query.Set("client_id", clientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("state", state)

	if codeChallenge != "" {
		query.Set("code_challenge", codeChallenge)
		query.Set("code_challenge_method", codeChallengeMethod)
	}
	if scope := ctx.Query("scope"); scope != "" {
		query.Set("scope", scope)
	}
	if nonce := ctx.Query("nonce"); nonce != "" {
		query.Set("nonce", nonce)
	}
	redirectURL.RawQuery = query.Encode()
	ctx.Redirect(http.StatusFound, redirectURL.String())
}

func (c *OAuthController) redirectToOAuthLogin(ctx *gin.Context, path, clientID, redirectURI, state, codeChallenge, codeChallengeMethod string) {
	redirectURL := url.URL{Path: path}
	query := redirectURL.Query()
	query.Set("client_id", clientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("state", state)

	if codeChallenge != "" {
		query.Set("code_challenge", codeChallenge)
		query.Set("code_challenge_method", codeChallengeMethod)
	}
	if scope := ctx.Query("scope"); scope != "" {
		query.Set("scope", scope)
	}
	if nonce := ctx.Query("nonce"); nonce != "" {
		query.Set("nonce", nonce)
	}
	redirectURL.RawQuery = query.Encode()
	ctx.Redirect(http.StatusFound, redirectURL.String())
}
