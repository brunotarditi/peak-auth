package main

import (
	"net/http"
	"time"

	"peak-auth/internal/api/controller"
	"peak-auth/internal/api/middleware"
	"peak-auth/internal/app"

	"github.com/gin-gonic/gin"
)

// SetupRoutes registra las rutas del servidor en el router Gin proporcionado.
func SetRoutes(r *gin.Engine, app *app.App) {

	r.Static("/static", "./web/static")
	r.GET("/favicon.ico", func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "/static/img/favicon.png")
	})

	// Redirección amigable desde la raíz del servidor hacia el panel
	r.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusSeeOther, "/admin")
	})

	//Inicializamos los controladores con las dependencias necesarias
	userCtrl := &controller.UserController{
		AppService:     app.AppService,
		UserService:    app.UserService,
		RuleService:    app.RuleService,
		RoleService:    app.RoleService,
		MfaService:     app.MfaService,
		StorageService: app.StorageService,
	}

	setupCtrl := &controller.SetupController{
		SetupService: app.SetupService,
		MfaService:   app.MfaService,
		TokenManager: app.TokenManager,
	}

	dashboardCtrl := &controller.DashboardController{
		AppService:  app.AppService,
		UserService: app.UserService,
	}

	appCtrl := &controller.ApplicationController{
		AppService:     app.AppService,
		UserService:    app.UserService,
		RuleService:    app.RuleService,
		RoleService:    app.RoleService,
		StorageService: app.StorageService,
	}
	brandingCtrl := controller.NewApplicationBrandingController(
		app.AppService,
		app.RuleService,
		app.StorageService,
	)

	loginCtrl := &controller.LoginController{
		UserService:  app.UserService,
		MfaService:   app.MfaService,
		TokenManager: app.TokenManager,
		SetupService: app.SetupService,
	}

	registerCtrl := &controller.RegisterController{
		UserService: app.UserService,
		AppService:  app.AppService,
	}

	roleCtrl := &controller.RoleController{
		RoleService: app.RoleService,
		AppService:  app.AppService,
	}

	ruleCtrl := &controller.RuleController{
		RuleService: app.RuleService,
		AppService:  app.AppService,
	}

	oauthCtrl := &controller.OAuthController{
		OAuthService:  app.OAuthService,
		UserService:   app.UserService,
		MfaService:    app.MfaService,
		TokenManager:  app.TokenManager,
		RuleService:   app.RuleService,
		AppService:    app.AppService,
		BrokerService: app.BrokerService,
	}

	brokerCtrl := controller.NewBrokerController(
		app.BrokerService,
		app.TokenManager,
		app.AppService,
		app.RuleService,
	)

	docsCtrl := &controller.DocsController{}

	discoveryCtrl := &controller.DiscoveryController{
		TokenManager: app.TokenManager,
	}

	introspectCtrl := &controller.IntrospectController{
		TokenManager: app.TokenManager,
		UserRepo:     app.UserRepo,
		UarRepo:      app.UarRepo,
	}

	healthCtrl := &controller.HealthController{
		HealthService: app.HealthService,
	}

	sessionCtrl := controller.NewSessionController(app.SessionService, app.UserService, app.UserRepo, app.StorageService, app.IdentityRepo)
	auditCtrl := controller.NewAuditController(app.AuditService, app.AppService)

	// Limitadores por IP para mitigar fuerza bruta en endpoints sensibles.
	loginLimiter := middleware.RateLimitMiddleware(10, time.Minute)
	resetLimiter := middleware.RateLimitMiddleware(5, time.Minute)
	tokenLimiter := middleware.RateLimitMiddleware(20, time.Minute)
	mfaSetupLimiter := middleware.RateLimitMiddleware(10, time.Minute)
	setupLimiter := middleware.RateLimitMiddleware(5, time.Minute)
	verifyLimiter := middleware.RateLimitMiddleware(10, time.Minute)
	ruleMutationLimiter := middleware.RateLimitMiddleware(20, time.Minute)
	healthLimiter := middleware.RateLimitMiddleware(60, time.Minute) // 1 req/seg por IP para monitores y balanceadores

	// ============================================================================
	// HEALTH & READINESS PROBES (Público, para Docker, Kubernetes y balanceadores)
	// ============================================================================
	r.GET("/health", healthLimiter, healthCtrl.Health)
	r.HEAD("/health", healthLimiter, healthCtrl.Health)
	r.GET("/ready", healthLimiter, healthCtrl.Ready)
	r.HEAD("/ready", healthLimiter, healthCtrl.Ready)

	// ============================================================================
	// OIDC & JWKS DISCOVERY (Público, CORS abierto para SDKs y librerías cliente)
	// ============================================================================
	r.GET("/.well-known/jwks.json", discoveryCtrl.JWKS)
	r.OPTIONS("/.well-known/jwks.json", discoveryCtrl.JWKS)
	r.GET("/.well-known/openid-configuration", discoveryCtrl.OpenIDConfiguration)
	r.OPTIONS("/.well-known/openid-configuration", discoveryCtrl.OpenIDConfiguration)

	// ============================================================================
	// TÉRMINOS & PRIVACIDAD (Público para usuarios, apps clientes y cumplimiento)
	// ============================================================================
	r.GET("/terms", docsCtrl.ShowTerms)
	r.GET("/privacy", docsCtrl.ShowPrivacy)

	// ============================================================================
	// OAUTH 2.0 & SSO FLOW (/oauth)
	// Flujo de autorización estándar con PKCE y vistas públicas de login SSO
	// ============================================================================
	oauth := r.Group("/oauth")
	oauth.Use(middleware.RequireHTTPSMiddleware())
	oauth.Use(middleware.CORSMiddleware(app.RuleService))
	{
		oauth.GET("/authorize", oauthCtrl.AuthorizeEndpoint)
		oauth.POST("/token", tokenLimiter, oauthCtrl.TokenEndpoint) // Token Exchange (S2S o SPA)
		oauth.OPTIONS("/token", oauthCtrl.TokenEndpoint)            // Preflight CORS para clientes SPA
		oauth.GET("/userinfo", oauthCtrl.UserInfoEndpoint)          // OIDC UserInfo (GET)
		oauth.POST("/userinfo", oauthCtrl.UserInfoEndpoint)         // OIDC UserInfo (POST)
		oauth.OPTIONS("/userinfo", oauthCtrl.UserInfoEndpoint)      // Preflight CORS para clientes SPA
		oauth.GET("/logout", oauthCtrl.LogoutEndpoint)              // Federated Logout (GET)
		oauth.POST("/logout", oauthCtrl.LogoutEndpoint)             // Federated Logout (POST)

		// Consent page for user authorization approval
		oauthConsent := oauth.Group("/consent")
		oauthConsent.Use(middleware.CSRFMiddleware())
		{
			oauthConsent.GET("", oauthCtrl.GetConsentPage)
			oauthConsent.POST("/approve", oauthCtrl.PostConsentApprove)
			oauthConsent.POST("/deny", oauthCtrl.PostConsentDeny)
		}

		// Flujo público de login para Web (SSO) protegido con CSRF
		oauthWeb := oauth.Group("/login")
		oauthWeb.Use(middleware.CSRFMiddleware())
		{
			oauthWeb.GET("", oauthCtrl.GetPublicLogin)
			oauthWeb.POST("", loginLimiter, oauthCtrl.PostPublicLogin)
			oauthWeb.GET("/mfa", oauthCtrl.GetPublicLoginMfa)
			oauthWeb.POST("/mfa/totp", loginLimiter, oauthCtrl.PostPublicLoginMfaTotp)
			oauthWeb.POST("/mfa/recovery", loginLimiter, oauthCtrl.PostPublicLoginMfaRecovery)
			oauthWeb.POST("/mfa/webauthn/finish", loginLimiter, oauthCtrl.PostPublicLoginMfaWebAuthnFinish)
			oauthWeb.GET("/mfa/setup", oauthCtrl.GetPublicLoginMfaSetup)
			oauthWeb.POST("/mfa/setup/verify", loginLimiter, oauthCtrl.PostPublicLoginMfaSetupVerify)
			oauthWeb.POST("/mfa/setup/webauthn/finish", loginLimiter, oauthCtrl.PostPublicLoginMfaSetupWebAuthnFinish)
		}

		// Flujo público de registro para Web (SSO) protegido con CSRF
		oauthRegister := oauth.Group("/register")
		oauthRegister.Use(middleware.CSRFMiddleware())
		{
			oauthRegister.GET("", oauthCtrl.GetPublicRegister)
			oauthRegister.POST("", loginLimiter, oauthCtrl.PostPublicRegister)
		}

		// Identity Brokering (Social Login con Google y GitHub)
		oauthBroker := oauth.Group("/broker")
		{
			oauthBroker.GET("/:provider/auth", loginLimiter, brokerCtrl.AuthEndpoint)
			oauthBroker.GET("/:provider/callback", loginLimiter, brokerCtrl.CallbackEndpoint)
		}
	}

	// ============================================================================
	// SETUP & RECOVERY (Acciones de cuenta y bootstrap inicial)
	// ============================================================================
	r.POST("/setup/auth", setupLimiter, middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), setupCtrl.AuthenticateSetup)
	r.GET("/setup", middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), setupCtrl.ShowSetup)
	r.POST("/setup", setupLimiter, middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), setupCtrl.ProcessSetup)
	r.GET("/setup/mfa", middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), setupCtrl.ShowSetupMFA)
	r.POST("/setup/mfa/verify", setupLimiter, middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), setupCtrl.ProcessSetupMFAVerify)
	r.GET("/verify", verifyLimiter, middleware.RequireHTTPSMiddleware(), middleware.CSRFMiddleware(), registerCtrl.GetVerifyEmail)
	r.POST("/verify", verifyLimiter, middleware.RequireHTTPSMiddleware(), middleware.CSRFMiddleware(), registerCtrl.PostVerifyEmail)
	r.GET("/reset-password", middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), userCtrl.GetResetPassword)
	r.POST("/reset-password", resetLimiter, middleware.RequireHTTPSMiddleware(), middleware.AdminCSRFMiddleware(), userCtrl.PostResetPassword)

	// ============================================================================
	// API V1 Pública para integraciones externas
	// ============================================================================
	api := r.Group("/api/v1")
	api.Use(middleware.RequireHTTPSMiddleware())
	api.Use(middleware.CORSMiddleware(app.RuleService))
	{
		api.POST("/login", loginLimiter, loginCtrl.Login)
		api.POST("/login/mfa/totp", loginLimiter, loginCtrl.VerifyMfaTotp)
		api.POST("/login/mfa/recovery", loginLimiter, loginCtrl.VerifyMfaRecovery)
		api.POST("/login/mfa/totp/setup", loginLimiter, loginCtrl.SetupTOTPLogin)
		api.POST("/login/mfa/totp/verify", loginLimiter, loginCtrl.VerifyTOTPLogin)
		api.GET("/login/mfa/webauthn/register/begin", loginLimiter, loginCtrl.BeginWebAuthnRegistrationLogin)
		api.POST("/login/mfa/webauthn/register/finish", loginLimiter, loginCtrl.FinishWebAuthnRegistrationLogin)
		api.POST("/register", loginLimiter, middleware.AppAuthMiddleware(app.AppRepo), registerCtrl.Register)
		api.POST("/refresh", loginLimiter, userCtrl.Refresh)
		// Token introspection endpoint for online validation (requires app authentication)
		api.POST("/introspect", middleware.AppAuthMiddleware(app.AppRepo), introspectCtrl.Introspect)
	}

	// ============================================================================
	// API V1 Protegida (MFA configuration)
	// ============================================================================
	apiPrivate := r.Group("/api/v1")
	apiPrivate.Use(middleware.RequireHTTPSMiddleware())
	apiPrivate.Use(middleware.RequestBodyLimitMiddleware(8 * 1024 * 1024))
	apiPrivate.Use(middleware.CORSMiddleware(app.RuleService))
	apiPrivate.Use(middleware.CookieCSRFMiddleware())
	apiPrivate.Use(middleware.AuthMiddleware(app.TokenManager, app.UserRepo))
	{
		apiPrivate.POST("/mfa/totp/setup", userCtrl.SetupTOTP)
		apiPrivate.POST("/mfa/totp/verify", mfaSetupLimiter, userCtrl.VerifyTOTP)
		apiPrivate.POST("/mfa/webauthn/setup", mfaSetupLimiter, userCtrl.BeginWebAuthnRegistration)
		apiPrivate.POST("/mfa/webauthn/verify", mfaSetupLimiter, userCtrl.FinishWebAuthnRegistration)
		apiPrivate.GET("/mfa/webauthn/credentials", userCtrl.ListWebAuthnKeys)
		apiPrivate.DELETE("/mfa/webauthn/credentials/:id", mfaSetupLimiter, userCtrl.DeleteWebAuthnKey)
		apiPrivate.POST("/mfa/totp/disable", mfaSetupLimiter, userCtrl.DisableMFA)
		apiPrivate.POST("/mfa/recovery/regenerate", mfaSetupLimiter, userCtrl.RegenerateRecoveryCodes)
		apiPrivate.GET("/mfa/status", userCtrl.GetMfaStatus)

		// Perfil de Usuario y Avatar
		apiPrivate.GET("/user/profile", userCtrl.GetProfile)
		apiPrivate.PATCH("/user/profile", userCtrl.PatchProfile)
		apiPrivate.POST("/user/avatar", userCtrl.PostUploadAvatar)
		apiPrivate.DELETE("/user/avatar", userCtrl.DeleteAvatar)

		// Gestión de Sesiones y Aplicaciones Autorizadas (Fase 3)
		apiPrivate.GET("/user/sessions", sessionCtrl.ListSessions)
		apiPrivate.DELETE("/user/sessions/:id", sessionCtrl.RevokeSession)
		apiPrivate.POST("/user/sessions/revoke-others", sessionCtrl.RevokeOtherSessions)
		apiPrivate.GET("/user/applications", sessionCtrl.ListAuthorizedApps)
		apiPrivate.DELETE("/user/applications/:client_id", sessionCtrl.RevokeAuthorizedApp)
	}

	// ============================================================================
	// --- RUTAS PÚBLICAS DE ADMINISTRACIÓN ---
	// ============================================================================
	adminPublic := r.Group("/admin")
	adminPublic.Use(middleware.RequireHTTPSMiddleware())
	adminPublic.Use(middleware.AdminCSRFMiddleware())
	adminPublic.Use(middleware.AdminGuestMiddleware(app.TokenManager))
	{
		adminPublic.GET("/login", loginCtrl.GetLoginForm)
		adminPublic.POST("/login", loginLimiter, loginCtrl.PostLoginForm)

		// Rutas para MFA en la administración
		adminPublic.GET("/login/mfa", loginCtrl.GetAdminMfaForm)
		adminPublic.POST("/login/mfa", loginLimiter, middleware.AdminCSRFMiddleware(), loginCtrl.PostAdminMfa)
		adminPublic.GET("/login/mfa/setup", loginCtrl.GetAdminMfaSetupForm)
		adminPublic.POST("/mfa/setup", loginLimiter, loginCtrl.PostAdminMfaSetup)
		adminPublic.POST("/mfa/verify", loginLimiter, loginCtrl.PostAdminMfaVerifySetup)
		adminPublic.GET("/login/mfa/webauthn/begin", loginLimiter, loginCtrl.BeginWebAuthnLogin)
		adminPublic.POST("/login/mfa/webauthn/finish", loginLimiter, middleware.AdminCSRFMiddleware(), loginCtrl.FinishWebAuthnLoginAdmin)

		// El setup también es accesible desde /admin/setup
		adminPublic.POST("/setup/auth", setupLimiter, middleware.AdminCSRFMiddleware(), setupCtrl.AuthenticateSetup)
		adminPublic.GET("/setup", setupCtrl.ShowSetup)
		adminPublic.POST("/setup", setupLimiter, middleware.AdminCSRFMiddleware(), setupCtrl.ProcessSetup)
		adminPublic.GET("/setup/mfa", setupCtrl.ShowSetupMFA)
		adminPublic.POST("/setup/mfa/verify", setupLimiter, middleware.AdminCSRFMiddleware(), setupCtrl.ProcessSetupMFAVerify)
	}

	// ============================================================================
	// --- RUTAS PRIVADAS DE ADMINISTRACIÓN ---
	// ============================================================================
	adminPrivate := r.Group("/admin")
	adminPrivate.Use(middleware.SecurityHeaderMiddleware())
	adminPrivate.Use(middleware.AdminCSRFMiddleware())
	adminPrivate.Use(middleware.AuthMiddleware(app.TokenManager, app.UserRepo))
	{
		adminPrivate.GET("/", middleware.PlatformScopeMiddleware(app.UarRepo, app.AppRepo), dashboardCtrl.Dashboard)
		adminPrivate.GET("/settings", sessionCtrl.GetSettingsPage)
		adminPrivate.POST("/settings/profile", middleware.RequestBodyLimitMiddleware(8*1024*1024), sessionCtrl.PostUpdateProfile)
		adminPrivate.POST("/settings/password", resetLimiter, sessionCtrl.PostUpdatePassword)
		adminPrivate.POST("/logout", loginCtrl.PostLogout)

		// Gestión de Apps (crear/listar = solo plataforma)
		adminPrivate.GET("/apps/new", middleware.PlatformAdminMiddleware(app.UarRepo, app.AppRepo), appCtrl.GetFormApp)
		adminPrivate.POST("/apps", middleware.PlatformAdminMiddleware(app.UarRepo, app.AppRepo), appCtrl.PostFormApp)

		// Documentación y Legal
		adminPrivate.GET("/docs", docsCtrl.ShowDocs)
		adminPrivate.GET("/docs/api", docsCtrl.ShowAPI)
		adminPrivate.GET("/terms", docsCtrl.ShowTerms)
		adminPrivate.GET("/privacy", docsCtrl.ShowPrivacy)

		// Detalle/edición de una app: requiere ser admin de ESA app (o plataforma)
		adminPrivate.GET("/apps/:id", middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "ADMIN"), appCtrl.GetAppDetails)
		adminPrivate.GET("/apps/:id/edit", middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "ADMIN"), appCtrl.GetEditApp)
		adminPrivate.POST("/apps/:id", middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "ADMIN"), appCtrl.UpdateFormApp)
		adminPrivate.POST("/apps/:id/delete", middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "OWNER"), appCtrl.PostDeleteApp)
		adminPrivate.POST("/apps/:id/transfer-ownership", middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "OWNER"), appCtrl.PostTransferOwnership)

		// Gestión de Roles GLOBALES del sistema (solo plataforma)
		adminPrivate.POST("/roles", middleware.PlatformAdminMiddleware(app.UarRepo, app.AppRepo), roleCtrl.PostRole)
		adminPrivate.DELETE("/roles", middleware.PlatformAdminMiddleware(app.UarRepo, app.AppRepo), roleCtrl.DeleteRole)

		// Gestión de Usuarios y configuración por App (requiere admin de ESA app)
		apps := adminPrivate.Group("/apps/:id")
		apps.Use(middleware.RoleMiddleware(app.UarRepo, app.AppRepo, "ADMIN"))
		{
			apps.GET("/users", userCtrl.GetAppUsers)
			apps.POST("/users", middleware.RequestBodyLimitMiddleware(1024*1024), registerCtrl.PostUsersInApp)
			apps.DELETE("/users/:user_id", userCtrl.RevokeUserAccess)
			apps.POST("/users/:user_id/unlock", userCtrl.PostUnlockUser)
			apps.POST("/users/:user_id/access-time", userCtrl.PostUpdateAccessTime)
			apps.POST("/users/:user_id/resend-verification", dashboardCtrl.PostSendVerification)
			apps.POST("/users/:user_id/send-reset", resetLimiter, dashboardCtrl.PostSendResetPassword)
			apps.GET("/rules", appCtrl.GetAppRules)
			apps.POST("/rules", ruleCtrl.PostDefaultRules)
			apps.POST("/rules/:code", ruleMutationLimiter, middleware.RequestBodyLimitMiddleware(64*1024), ruleCtrl.PostAppRule)
			apps.PUT("/rules/:code", ruleMutationLimiter, middleware.RequestBodyLimitMiddleware(64*1024), ruleCtrl.PutAppRule)
			apps.DELETE("/rules/:code", ruleCtrl.DeleteAppRule)
			apps.POST("/secret", appCtrl.PostRegenerateSecret)

			// Roles propios de la app (solo si la app tiene el sistema de roles activo)
			apps.POST("/roles", middleware.RequestBodyLimitMiddleware(256*1024), roleCtrl.PostAppRole)
			apps.DELETE("/roles/:code", roleCtrl.DeleteAppRole)

			// Auditoría contextual de la aplicación
			apps.GET("/audit", auditCtrl.GetAppAuditPage)
			apps.GET("/audit/:log_id", auditCtrl.GetAppAuditDetail)

			// Personalización y Temas (Branding)
			apps.GET("/branding", brandingCtrl.GetAppBranding)
			apps.POST("/branding", middleware.RequestBodyLimitMiddleware(8*1024*1024), brandingCtrl.PostAppBranding)
			apps.POST("/branding/reset", brandingCtrl.PostAppThemeReset)
			apps.POST("/branding/upload-logo", middleware.RequestBodyLimitMiddleware(6*1024*1024), brandingCtrl.PostAppUploadLogo)
			apps.POST("/branding/upload-favicon", middleware.RequestBodyLimitMiddleware(3*1024*1024), brandingCtrl.PostAppUploadFavicon)
		}
	}

}
