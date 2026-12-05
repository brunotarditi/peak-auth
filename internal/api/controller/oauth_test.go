package controller

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"peak-auth/internal/api/request"
	"peak-auth/internal/api/response"
	"peak-auth/internal/auth"
	"peak-auth/internal/service"
	"peak-auth/internal/store/model"
	"peak-auth/internal/store/repo"
	"peak-auth/internal/util"
)

// --- Mocks para pruebas OAuth del Controller ---

type testOAuthRepo struct {
	codes    map[string]*model.OAuthCode
	consents map[string]bool // key: "userID:clientID"
}

func newTestOAuthRepo() *testOAuthRepo {
	return &testOAuthRepo{
		codes:    make(map[string]*model.OAuthCode),
		consents: make(map[string]bool),
	}
}

func (r *testOAuthRepo) CreateCode(code *model.OAuthCode) error {
	r.codes[code.Code] = code
	return nil
}

func (r *testOAuthRepo) GetAndConsumeCode(codeStr string) (*model.OAuthCode, error) {
	code, exists := r.codes[codeStr]
	if !exists {
		return nil, fmt.Errorf("código inválido o expirado")
	}
	delete(r.codes, codeStr)
	return code, nil
}

func (r *testOAuthRepo) GetAndConsumeCodeForClient(codeStr string, clientID string) (*model.OAuthCode, error) {
	code, exists := r.codes[codeStr]
	if !exists {
		return nil, fmt.Errorf("código inválido o expirado")
	}

	// Validate expiration before consuming
	if time.Now().After(code.ExpiresAt) {
		return nil, fmt.Errorf("el código de autorización ha expirado")
	}

	// Validate client binding before consuming
	if code.ClientID != clientID {
		return nil, fmt.Errorf("el código no pertenece a este client_id")
	}

	delete(r.codes, codeStr)
	return code, nil
}

func (r *testOAuthRepo) DeleteExpiredCodes() error { return nil }

func (r *testOAuthRepo) HasValidConsent(userID uint, clientID string) (bool, error) {
	key := fmt.Sprintf("%d:%s", userID, clientID)
	return r.consents[key], nil
}

func (r *testOAuthRepo) CreateConsent(consent *model.UserConsent) error {
	key := fmt.Sprintf("%d:%s", consent.UserID, consent.ClientID)
	r.consents[key] = true
	return nil
}

func (r *testOAuthRepo) RevokeConsent(userID uint, clientID string) error {
	key := fmt.Sprintf("%d:%s", userID, clientID)
	delete(r.consents, key)
	return nil
}

func (r *testOAuthRepo) FindConsentsByUser(userID uint) ([]model.UserConsent, error) {
	var list []model.UserConsent
	for key, ok := range r.consents {
		if ok && strings.HasPrefix(key, fmt.Sprintf("%d:", userID)) {
			parts := strings.Split(key, ":")
			list = append(list, model.UserConsent{
				UserID:   userID,
				ClientID: parts[1],
			})
		}
	}
	return list, nil
}

type testAppRepo struct {
	apps map[string]*model.Application
}

func newTestAppRepo() *testAppRepo {
	return &testAppRepo{apps: make(map[string]*model.Application)}
}

func (r *testAppRepo) FindByAppID(appID string) (model.Application, error) {
	app, exists := r.apps[appID]
	if !exists {
		return model.Application{}, fmt.Errorf("app no encontrada")
	}
	return *app, nil
}

func (r *testAppRepo) ValidateSecret(appID, secret string) (model.Application, error) {
	app, exists := r.apps[appID]
	if !exists {
		return model.Application{}, fmt.Errorf("app no encontrada")
	}
	if !app.IsActive {
		return model.Application{}, fmt.Errorf("la aplicación está desactivada")
	}
	if app.SecretKey != secret {
		return model.Application{}, fmt.Errorf("secreto inválido")
	}
	return *app, nil
}

func (r *testAppRepo) Create(app *model.Application) error                          { return nil }
func (r *testAppRepo) Update(app *model.Application) error                          { return nil }
func (r *testAppRepo) UpdateColumns(id uint, columns map[string]interface{}) error  { return nil }
func (r *testAppRepo) Delete(id uint) error                                         { return nil }
func (r *testAppRepo) FindByID(id uint) (model.Application, error)                  { return model.Application{}, nil }
func (r *testAppRepo) FindByName(name string) (model.Application, error)            { return model.Application{}, nil }
func (r *testAppRepo) GetAppsWithUserCount() ([]response.AppStatsResponse, error)   { return nil, nil }
func (r *testAppRepo) GetAppsForUser(userID uint) ([]response.AppStatsResponse, error) {
	return nil, nil
}

var _ repo.ApplicationRepository = (*testAppRepo)(nil)

type testUserService struct {
	service.UserService
	completeLoginFn func(userID uint, publicAppID string, mfaCompleted bool) (response.TokenResponse, error)
	findUserFn      func(userID uint) (*model.User, error)
	registerFn      func(req request.RegisterRequest) (model.User, error)
}

func (u *testUserService) Register(req request.RegisterRequest) (model.User, error) {
	if u.registerFn != nil {
		return u.registerFn(req)
	}
	return model.User{
		Model:      gorm.Model{ID: 99},
		Email:      req.Email,
		IsActive:   true,
		IsVerified: true,
	}, nil
}

func (u *testUserService) CompleteLoginWithMfa(userID uint, publicAppID string, mfaCompleted bool, clientInfo ...string) (response.TokenResponse, error) {
	if u.completeLoginFn != nil {
		return u.completeLoginFn(userID, publicAppID, mfaCompleted)
	}
	return response.TokenResponse{}, nil
}

func (u *testUserService) FindVerifiedUserByID(userID uint) (*model.User, error) {
	if u.findUserFn != nil {
		return u.findUserFn(userID)
	}
	return &model.User{
		Email:        "user@client.com",
		IsActive:     true,
		IsVerified:   true,
		AuthzVersion: 0,
	}, nil
}

func setupOAuthControllerTest(t *testing.T) (*gin.Engine, *auth.JWTManager, *testOAuthRepo, *testAppRepo) {
	return setupOAuthControllerTestWithUserAndRules(t, nil, nil)
}

func setupOAuthControllerTestWithUser(t *testing.T, customUserSvc *testUserService) (*gin.Engine, *auth.JWTManager, *testOAuthRepo, *testAppRepo) {
	return setupOAuthControllerTestWithUserAndRules(t, customUserSvc, nil)
}

func setupOAuthControllerTestWithUserAndRules(t *testing.T, customUserSvc *testUserService, customRules *mockRuleServiceForOAuth) (*gin.Engine, *auth.JWTManager, *testOAuthRepo, *testAppRepo) {
	t.Helper()

	// Generar clave privada RSA para el test
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("error al generar clave RSA: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})

	t.Setenv("JWT_PRIVATE_KEY", string(pemBytes))
	t.Setenv("JWT_ISSUER", "peak-auth")

	tm, err := auth.NewJWTManager()
	if err != nil {
		t.Fatalf("error creando TokenManager: %v", err)
	}

	appRepo := newTestAppRepo()
	appRepo.apps["client-portal"] = &model.Application{
		ID:          10,
		AppID:       "client-portal",
		SecretKey:   "client-portal-secret-12345",
		RedirectURL: "https://portal.client.com/oauth/callback",
		IsActive:    true,
	}

	oauthRepo := newTestOAuthRepo()
	oauthSvc := service.NewOAuthService(oauthRepo, appRepo)

	mockUserSvc := customUserSvc
	if mockUserSvc == nil {
		mockUserSvc = &testUserService{
			completeLoginFn: func(userID uint, publicAppID string, mfaCompleted bool) (response.TokenResponse, error) {
				token, err := tm.GenerateToken(userID, "user@client.com", publicAppID, []string{"USER"}, time.Hour, mfaCompleted, 0)
				if err != nil {
					return response.TokenResponse{}, err
				}
				return response.TokenResponse{
					AccessToken:  token,
					RefreshToken: "dummy_refresh_token",
					ExpiresIn:    3600,
				}, nil
			},
		}
	}

	mockRules := customRules
	if mockRules == nil {
		mockRules = &mockRuleServiceForOAuth{
			rules: []model.ApplicationRules{
				{
					ApplicationID: 1,
					Code:          util.REGISTRATION_POLICY,
					Value:         []byte(`{"mode":"public","default_role":"USER"}`),
					IsActive:      true,
				},
			},
		}
	}
	mockAppAdmin := &mockAppAdminService{}

	ctrl := &OAuthController{
		OAuthService: oauthSvc,
		UserService:  mockUserSvc,
		TokenManager: tm,
		RuleService:  mockRules,
		AppService:   mockAppAdmin,
	}

	r := gin.New()
	tmpl := template.Must(template.New("error.html").Parse("<html>{{.Title}}: {{.Message}}</html>"))
	template.Must(tmpl.New("oauth_login.html").Parse("<html>Login {{.AllowRegistration}}</html>"))
	template.Must(tmpl.New("oauth_register.html").Parse("<html>Register {{.Error}} {{.Success}}</html>"))
	r.SetHTMLTemplate(tmpl)

	oauth := r.Group("/oauth")
	{
		oauth.GET("/authorize", ctrl.AuthorizeEndpoint)
		oauth.POST("/token", ctrl.TokenEndpoint)
		oauth.OPTIONS("/token", ctrl.TokenEndpoint)
		oauth.GET("/userinfo", ctrl.UserInfoEndpoint)
		oauth.POST("/userinfo", ctrl.UserInfoEndpoint)
		oauth.OPTIONS("/userinfo", ctrl.UserInfoEndpoint)
		oauth.GET("/logout", ctrl.LogoutEndpoint)
		oauth.POST("/logout", ctrl.LogoutEndpoint)
		oauth.GET("/login", ctrl.GetPublicLogin)
		oauth.GET("/register", ctrl.GetPublicRegister)
		oauth.POST("/register", ctrl.PostPublicRegister)
	}

	return r, tm, oauthRepo, appRepo
}

// TestOAuth_Authorize_RedirectsToLoginWhenNoSession verifica que sin sesión SSO se redirija a /oauth/login
func TestOAuth_Authorize_RedirectsToLoginWhenNoSession(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=state-123", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba status 302 Found, obtenido: %d", w.Code)
	}

	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/login") {
		t.Fatalf("se esperaba redirección a /oauth/login, obtenido: %s", location)
	}
	if !strings.Contains(location, "client_id=client-portal") || !strings.Contains(location, "state=state-123") {
		t.Fatalf("la redirección a login no preservó los parámetros requeridos: %s", location)
	}
}

// TestOAuth_Authorize_PasswordResetRevocation_RedirectsToLogin verifica que una sesión emitida previa a un cambio de contraseña sea invalidada
func TestOAuth_Authorize_PasswordResetRevocation_RedirectsToLogin(t *testing.T) {
	resetTime := time.Now().Add(10 * time.Minute)
	userSvc := &testUserService{
		findUserFn: func(userID uint) (*model.User, error) {
			return &model.User{
				Email:             "user@client.com",
				IsActive:          true,
				IsVerified:        true,
				PasswordChangedAt: &resetTime,
				AuthzVersion:      0,
			}, nil
		},
	}
	r, tm, _, _ := setupOAuthControllerTestWithUser(t, userSvc)

	// Token emitido antes del cambio de contraseña
	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=state-123", nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found redirigiendo a login, obtenido: %d", w.Code)
	}
	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/login") {
		t.Fatalf("se esperaba redirección a /oauth/login por cambio de contraseña, obtenido: %s", location)
	}
}

// TestOAuth_Authorize_AuthzVersionMismatch_RedirectsToLogin verifica que un token con authz_version revocado sea invalidado
func TestOAuth_Authorize_AuthzVersionMismatch_RedirectsToLogin(t *testing.T) {
	userSvc := &testUserService{
		findUserFn: func(userID uint) (*model.User, error) {
			return &model.User{
				Email:        "user@client.com",
				IsActive:     true,
				IsVerified:   true,
				AuthzVersion: 5, // Usuario revocado con versión superior
			}, nil
		},
	}
	r, tm, _, _ := setupOAuthControllerTestWithUser(t, userSvc)

	// Token emitido con authz_version = 0
	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=state-123", nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found redirigiendo a login, obtenido: %d", w.Code)
	}
	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/login") {
		t.Fatalf("se esperaba redirección a /oauth/login por authz_version mismatch, obtenido: %s", location)
	}
}

// TestOAuth_Authorize_InactiveUser_RedirectsToLogin verifica que un usuario desactivado no pueda continuar la sesión SSO
func TestOAuth_Authorize_InactiveUser_RedirectsToLogin(t *testing.T) {
	userSvc := &testUserService{
		findUserFn: func(userID uint) (*model.User, error) {
			return &model.User{
				Email:        "user@client.com",
				IsActive:     false, // Desactivado
				IsVerified:   true,
				AuthzVersion: 0,
			}, nil
		},
	}
	r, tm, _, _ := setupOAuthControllerTestWithUser(t, userSvc)

	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=state-123", nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found redirigiendo a login, obtenido: %d", w.Code)
	}
	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/login") {
		t.Fatalf("se esperaba redirección a /oauth/login por usuario inactivo, obtenido: %s", location)
	}
}

// TestOAuth_PKCE_FullFlow_And_ReplayProtection prueba el flujo E2E completo:
// authorize con sesión activa -> emite código -> canje por token con PKCE verifier -> rechazo en reintento (replay).
func TestOAuth_PKCE_FullFlow_And_ReplayProtection(t *testing.T) {
	r, tm, oauthRepo, _ := setupOAuthControllerTest(t)

	// 1. Crear sesión SSO válida de Peak Auth
	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	// 1.5. Grant consent for the user to the client (simulating prior consent)
	oauthRepo.CreateConsent(&model.UserConsent{
		UserID:        42,
		ClientID:      "client-portal",
		ApplicationID: 10,
		GrantedAt:     time.Now(),
	})

	// 2. Generar PKCE verifier y challenge (S256)
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk0123456789"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	// 3. Solicitar autorización GET /oauth/authorize
	authURL := fmt.Sprintf("/oauth/authorize?client_id=client-portal&redirect_uri=%s&response_type=code&state=test-state-xyz&code_challenge=%s&code_challenge_method=S256",
		url.QueryEscape("https://portal.client.com/oauth/callback"),
		url.QueryEscape(codeChallenge),
	)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found tras autorización con sesión, obtenido: %d, body: %s", w.Code, w.Body.String())
	}

	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "https://portal.client.com/oauth/callback") {
		t.Fatalf("redirección a callback inválida: %s", location)
	}

	redirectParsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("error parseando URL de callback: %v", err)
	}

	code := redirectParsed.Query().Get("code")
	if code == "" {
		t.Fatalf("el código de autorización no fue incluido en el callback: %s", location)
	}
	if redirectParsed.Query().Get("state") != "test-state-xyz" {
		t.Fatalf("el parámetro state no coincide: %s", redirectParsed.Query().Get("state"))
	}

	// 4. Intercambiar código por Access Token (POST /oauth/token)
	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-portal"},
		"client_secret": {"client-portal-secret-12345"},
		"code":          {code},
		"redirect_uri":  {"https://portal.client.com/oauth/callback"},
		"code_verifier": {codeVerifier},
	}

	wToken := httptest.NewRecorder()
	reqToken, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	reqToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wToken, reqToken)

	if wToken.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 OK en /oauth/token, obtenido: %d, body: %s", wToken.Code, wToken.Body.String())
	}

	var tokenResp map[string]interface{}
	if err := json.Unmarshal(wToken.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("error decodificando respuesta JSON: %v", err)
	}

	accessToken, ok := tokenResp["access_token"].(string)
	if !ok || accessToken == "" {
		t.Fatalf("access_token no devuelto o vacío: %+v", tokenResp)
	}
	if tokenResp["token_type"] != "Bearer" {
		t.Errorf("token_type esperado 'Bearer', obtenido: %v", tokenResp["token_type"])
	}

	// 5. Validar que el token emitido sea verificado exitosamente para la app correspondiente
	claims, err := tm.VerifyTokenForApp(accessToken, "client-portal")
	if err != nil {
		t.Fatalf("el token emitido falló la verificación criptográfica: %v", err)
	}
	if claims.Subject != "42" {
		t.Errorf("subject esperado '42', obtenido: %s", claims.Subject)
	}
	if claims.AppID != "client-portal" {
		t.Errorf("app_id esperado 'client-portal', obtenido: %s", claims.AppID)
	}

	// 6. PROTECCIÓN CONTRA REPLAY: Reintentar canjear el mismo código debe ser rechazado inmediatamente
	wReplay := httptest.NewRecorder()
	reqReplay, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	reqReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wReplay, reqReplay)

	if wReplay.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request al reutilizar código (replay attack), obtenido: %d", wReplay.Code)
	}

	var replayResp map[string]interface{}
	_ = json.Unmarshal(wReplay.Body.Bytes(), &replayResp)
	if replayResp["error"] != "invalid_grant" {
		t.Errorf("se esperaba error 'invalid_grant' en replay attack, obtenido: %v", replayResp["error"])
	}

	// 7. AISLAMIENTO SEC-05: Un access token normal colocado en peak_session NO debe ser aceptado como sesión SSO
	accessAsCookie, _ := tm.GenerateToken(42, "user@client.com", util.AppIdPeakAuth, []string{"USER"}, time.Hour, true, 0)
	wSpoof := httptest.NewRecorder()
	reqSpoof, _ := http.NewRequest(http.MethodGet, authURL, nil)
	reqSpoof.AddCookie(&http.Cookie{Name: "peak_session", Value: accessAsCookie})
	r.ServeHTTP(wSpoof, reqSpoof)
	if wSpoof.Code != http.StatusFound || !strings.HasPrefix(wSpoof.Header().Get("Location"), "/oauth/login") {
		t.Fatalf("se esperaba redirección a /oauth/login cuando peak_session contiene un access token, obtenido status=%d loc=%s", wSpoof.Code, wSpoof.Header().Get("Location"))
	}
}

// TestOAuth_PKCE_WrongVerifier_Rejected comprueba que un code_verifier incorrecto cause invalid_grant
func TestOAuth_PKCE_WrongVerifier_Rejected(t *testing.T) {
	r, tm, oauthRepo, _ := setupOAuthControllerTest(t)

	sessionToken, _ := tm.GenerateSSOSessionToken(10, "u@test.com", time.Hour, true, 0)

	// Grant consent
	oauthRepo.CreateConsent(&model.UserConsent{
		UserID:        10,
		ClientID:      "client-portal",
		ApplicationID: 10,
		GrantedAt:     time.Now(),
	})

	codeVerifier := "legitimate-code-verifier-string-1234567890"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	authURL := fmt.Sprintf("/oauth/authorize?client_id=client-portal&redirect_uri=%s&response_type=code&code_challenge=%s&code_challenge_method=S256",
		url.QueryEscape("https://portal.client.com/oauth/callback"),
		url.QueryEscape(codeChallenge),
	)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Canje con code_verifier alterado/incorrecto
	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-portal"},
		"client_secret": {"client-portal-secret-12345"},
		"code":          {code},
		"redirect_uri":  {"https://portal.client.com/oauth/callback"},
		"code_verifier": {"wrong-altered-verifier-value-999999999999"},
	}

	wToken := httptest.NewRecorder()
	reqToken, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	reqToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wToken, reqToken)

	if wToken.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request por verifier alterado, obtenido: %d", wToken.Code)
	}
}

// TestOAuth_InvalidClientSecret_Rejected comprueba que credenciales inválidas impidan el canje
func TestOAuth_InvalidClientSecret_Rejected(t *testing.T) {
	r, tm, oauthRepo, _ := setupOAuthControllerTest(t)

	sessionToken, _ := tm.GenerateSSOSessionToken(10, "u@test.com", time.Hour, true, 0)

	// Grant consent
	oauthRepo.CreateConsent(&model.UserConsent{
		UserID:        10,
		ClientID:      "client-portal",
		ApplicationID: 10,
		GrantedAt:     time.Now(),
	})

	authURL := fmt.Sprintf("/oauth/authorize?client_id=client-portal&redirect_uri=%s&response_type=code",
		url.QueryEscape("https://portal.client.com/oauth/callback"),
	)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")

	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-portal"},
		"client_secret": {"incorrect-password-secret"},
		"code":          {code},
		"redirect_uri":  {"https://portal.client.com/oauth/callback"},
	}

	wToken := httptest.NewRecorder()
	reqToken, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	reqToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wToken, reqToken)

	if wToken.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request por secreto inválido, obtenido: %d", wToken.Code)
	}
}

// TestOAuth_Authorize_RedirectURIMismatch_Rejected comprueba que se rechace un redirect_uri no registrado
func TestOAuth_Authorize_RedirectURIMismatch_Rejected(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://evil-attacker.com/cb&response_type=code", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request por redirect_uri ajena, obtenido: %d", w.Code)
	}
}

// TestOAuth_Authorize_UnknownClientID_Rejected comprueba que se rechace un client_id inexistente
func TestOAuth_Authorize_UnknownClientID_Rejected(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=unknown-client-xyz&redirect_uri=https://portal.client.com/oauth/callback&response_type=code", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request por client_id desconocido, obtenido: %d", w.Code)
	}
}

// TestOAuth_Authorize_WithoutConsent_RedirectsToConsentPage verifica que sin consentimiento previo se redirija a la página de consentimiento
func TestOAuth_Authorize_WithoutConsent_RedirectsToConsentPage(t *testing.T) {
	r, tm, _, _ := setupOAuthControllerTest(t)

	// Create valid session but NO consent
	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=test-state", nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found redirigiendo a consent, obtenido: %d", w.Code)
	}

	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/consent") {
		t.Fatalf("se esperaba redirección a /oauth/consent, obtenido: %s", location)
	}

	// Verify OAuth parameters are preserved in redirect
	if !strings.Contains(location, "client_id=client-portal") {
		t.Fatalf("client_id no preservado en redirección a consent: %s", location)
	}
	if !strings.Contains(location, "state=test-state") {
		t.Fatalf("state no preservado en redirección a consent: %s", location)
	}
}

// TestOAuth_Authorize_WithConsent_IssuesCodeDirectly verifica que con consentimiento previo se emita el código directamente
func TestOAuth_Authorize_WithConsent_IssuesCodeDirectly(t *testing.T) {
	r, tm, oauthRepo, _ := setupOAuthControllerTest(t)

	// Create valid session AND grant consent
	sessionToken, err := tm.GenerateSSOSessionToken(42, "user@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando token de sesión: %v", err)
	}

	oauthRepo.CreateConsent(&model.UserConsent{
		UserID:        42,
		ClientID:      "client-portal",
		ApplicationID: 10,
		GrantedAt:     time.Now(),
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback&response_type=code&state=test-state", nil)
	req.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 Found redirigiendo a callback, obtenido: %d", w.Code)
	}

	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "https://portal.client.com/oauth/callback") {
		t.Fatalf("se esperaba redirección a callback con código, obtenido: %s", location)
	}

	// Verify code is present
	redirectParsed, _ := url.Parse(location)
	code := redirectParsed.Query().Get("code")
	if code == "" {
		t.Fatalf("código de autorización no incluido en callback: %s", location)
	}
}

// TestOAuth_Token_ExpiredCode_Rejected comprueba que un código expirado no pueda canjearse
func TestOAuth_Token_ExpiredCode_Rejected(t *testing.T) {
	r, _, oauthRepo, _ := setupOAuthControllerTest(t)

	expiredCode := "expired-test-code-12345"
	oauthRepo.codes[expiredCode] = &model.OAuthCode{
		Code:        expiredCode,
		UserID:      42,
		ClientID:    "client-portal",
		RedirectURI: "https://portal.client.com/oauth/callback",
		ExpiresAt:   time.Now().Add(-10 * time.Minute), // Expirado hace 10m
	}

	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-portal"},
		"client_secret": {"client-portal-secret-12345"},
		"code":          {expiredCode},
		"redirect_uri":  {"https://portal.client.com/oauth/callback"},
	}

	wToken := httptest.NewRecorder()
	reqToken, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	reqToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wToken, reqToken)

	if wToken.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba 400 Bad Request por código expirado, obtenido: %d", wToken.Code)
	}
}

// TestOAuth_LogoutEndpoint comprueba que el endpoint de logout limpie la sesión SSO y soporte redirección
func TestOAuth_LogoutEndpoint(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	t.Run("Logout sin redirect_uri retorna JSON 200 y borra cookie", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout", nil)
		req.AddCookie(&http.Cookie{Name: "peak_session", Value: "valid_session_token"})
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("se esperaba 200 OK, obtenido: %d", w.Code)
		}
		setCookie := w.Header().Get("Set-Cookie")
		if !strings.Contains(setCookie, "peak_session=") || !strings.Contains(setCookie, "Max-Age=0") {
			t.Fatalf("se esperaba que la cookie peak_session fuera borrada, Set-Cookie: %s", setCookie)
		}
	})

	t.Run("Logout con redirect_uri redirige 303 y borra cookie", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback", nil)
		req.AddCookie(&http.Cookie{Name: "peak_session", Value: "valid_session_token"})
		r.ServeHTTP(w, req)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("se esperaba 303 See Other, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "https://portal.client.com/oauth/callback" {
			t.Fatalf("se esperaba redirección a https://portal.client.com/oauth/callback, obtenido: %s", loc)
		}
	})

	t.Run("Logout POST con post_logout_redirect_uri redirige 303", func(t *testing.T) {
		w := httptest.NewRecorder()
		form := url.Values{
			"client_id":                {"client-portal"},
			"post_logout_redirect_uri": {"https://portal.client.com/oauth/callback"},
		}
		req, _ := http.NewRequest(http.MethodPost, "/oauth/logout", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("se esperaba 303 See Other, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "https://portal.client.com/oauth/callback" {
			t.Fatalf("se esperaba redirección a post_logout_redirect_uri, obtenido: %s", loc)
		}
	})
}

func TestOAuth_DeactivatedApp(t *testing.T) {
	r, _, _, appRepo := setupOAuthControllerTest(t)

	appRepo.apps["disabled-app"] = &model.Application{
		ID:          20,
		AppID:       "disabled-app",
		SecretKey:   "disabled-secret",
		RedirectURL: "https://disabled.com/callback",
		IsActive:    false,
	}

	t.Run("App desactivada no puede autorizar flujo OAuth", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=disabled-app&redirect_uri=https://disabled.com/callback&response_type=code", nil)
		r.ServeHTTP(w, req)

		if w.Code == http.StatusFound {
			t.Fatalf("App desactivada no debería permitir autorización, obtuvo redirect: %v", w.Header().Get("Location"))
		}
	})

	t.Run("App desactivada no puede intercambiar token", func(t *testing.T) {
		w := httptest.NewRecorder()
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"disabled-app"},
			"client_secret": {"disabled-secret"},
			"code":          {"any-code"},
			"redirect_uri":  {"https://disabled.com/callback"},
		}
		req, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ServeHTTP(w, req)

		if w.Code == http.StatusOK {
			t.Fatalf("App desactivada no debe permitir intercambio de token, obtuvo 200 OK")
		}
	})
}

func TestOAuth_Logout_OpenRedirectPrevention(t *testing.T) {
	r, tm, _, _ := setupOAuthControllerTest(t)

	t.Run("Logout sin parámetros retorna 200 OK y limpia sesión", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("se esperaba 200 OK, obtenido: %d", w.Code)
		}
		// Verificar que la cookie peak_session se eliminó (MaxAge < 0)
		cookies := w.Result().Cookies()
		var sessionCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == "peak_session" {
				sessionCookie = c
				break
			}
		}
		if sessionCookie == nil || sessionCookie.MaxAge >= 0 {
			t.Fatalf("se esperaba cookie peak_session expirada")
		}
	})

	t.Run("Logout con URL maliciosa externa sin client_id es bloqueado (400)", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?post_logout_redirect_uri=https://evil.com/phishing", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("se esperaba 400 Bad Request por intento de Open Redirect, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Fatalf("no debió haber cabecera Location hacia sitio externo, obtenido: %s", loc)
		}
	})

	t.Run("Logout con client_id pero URL externa no registrada es bloqueado (400)", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?client_id=client-portal&post_logout_redirect_uri=https://evil.com/phishing", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("se esperaba 400 Bad Request por redirect URI no registrada, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Fatalf("no debió haber cabecera Location hacia sitio externo, obtenido: %s", loc)
		}
	})

	t.Run("Logout con client_id y redirect_uri registrada redirige exitosamente (303)", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?client_id=client-portal&post_logout_redirect_uri=https://portal.client.com/oauth/callback", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("se esperaba 303 See Other, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "https://portal.client.com/oauth/callback" {
			t.Fatalf("se esperaba redirección a https://portal.client.com/oauth/callback, obtenido: %s", loc)
		}
	})

	t.Run("Logout con client_id y redirect_uri en el MISMO ORIGEN (misma app, ruta diferente como login) redirige exitosamente (303)", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?client_id=client-portal&post_logout_redirect_uri=https://portal.client.com/auth/login", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("se esperaba 303 See Other, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "https://portal.client.com/auth/login" {
			t.Fatalf("se esperaba redirección a https://portal.client.com/auth/login, obtenido: %s", loc)
		}
	})

	t.Run("Logout con id_token_hint y sin client_id explícito resuelve cliente y redirige (303)", func(t *testing.T) {
		idToken, err := tm.GenerateToken(1, "user@client.com", "client-portal", []string{"USER"}, time.Hour, false, 0)
		if err != nil {
			t.Fatalf("error generando idToken: %v", err)
		}

		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/logout?id_token_hint="+idToken+"&post_logout_redirect_uri=https://portal.client.com/auth/login", nil)
		r.ServeHTTP(w, req)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("se esperaba 303 See Other, obtenido: %d", w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "https://portal.client.com/auth/login" {
			t.Fatalf("se esperaba redirección a https://portal.client.com/auth/login, obtenido: %s", loc)
		}
	})
}

func TestOAuth_TokenEndpoint_ClientSecretBasic(t *testing.T) {
	r, _, oauthRepo, _ := setupOAuthControllerTest(t)

	clientID := "client-portal"
	clientSecret := "client-portal-secret-12345"
	redirectURI := "https://portal.client.com/oauth/callback"

	codeVerifier := "basic-auth-verifier-123456789012345678901234"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	code := "test-code-basic-123"
	oauthRepo.codes[code] = &model.OAuthCode{
		Code:                code,
		UserID:              42,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		MfaCompleted:        true,
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}

	// Enviar solo code y redirect_uri en el body, credenciales en Authorization: Basic
	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, clientSecret)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 OK con client_secret_basic, obtenido: %d, body: %s", w.Code, w.Body.String())
	}

	var tokenResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("error parseando respuesta: %v", err)
	}

	accessToken, ok := tokenResp["access_token"].(string)
	if !ok || accessToken == "" {
		t.Fatalf("no se recibió access_token válido")
	}

	// Verificar cabeceras de seguridad
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("se esperaba Cache-Control: no-store, obtenido: %q", w.Header().Get("Cache-Control"))
	}
	if w.Header().Get("Pragma") != "no-cache" {
		t.Errorf("se esperaba Pragma: no-cache, obtenido: %q", w.Header().Get("Pragma"))
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("se esperaba Access-Control-Allow-Origin: *, obtenido: %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestOAuth_TokenEndpoint_PublicClientPKCE(t *testing.T) {
	r, _, oauthRepo, _ := setupOAuthControllerTest(t)

	clientID := "client-portal"
	redirectURI := "https://portal.client.com/oauth/callback"

	codeVerifier := "public-client-pkce-verifier-12345678901234567890"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	code := "test-code-public-123"
	oauthRepo.codes[code] = &model.OAuthCode{
		Code:                code,
		UserID:              42,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		MfaCompleted:        false,
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}

	// Solicitud sin client_secret (método auth "none")
	tokenReqBody := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenReqBody.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 OK para cliente público con PKCE, obtenido: %d, body: %s", w.Code, w.Body.String())
	}

	var tokenResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("error parseando respuesta: %v", err)
	}

	if _, ok := tokenResp["access_token"].(string); !ok {
		t.Fatalf("access_token no devuelto")
	}
}

func TestOAuth_TokenEndpoint_CORSPreflight(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodOptions, "/oauth/token", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("se esperaba status 204 No Content en preflight OPTIONS, obtenido: %d", w.Code)
	}

	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("se esperaba Access-Control-Allow-Origin: *, obtenido: %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("se esperaba POST en Access-Control-Allow-Methods, obtenido: %q", w.Header().Get("Access-Control-Allow-Methods"))
	}
}

type mockOAuthAppService struct {
	service.ApplicationService
	app model.Application
}

func (m *mockOAuthAppService) GetAppDetails(appID string) (model.Application, error) {
	if appID == m.app.AppID {
		return m.app, nil
	}
	return model.Application{}, fmt.Errorf("app no encontrada")
}

type mockOAuthRuleService struct {
	service.ApplicationRuleService
	rules []model.ApplicationRules
}

func (m *mockOAuthRuleService) FindRulesByAppID(appID uint) ([]model.ApplicationRules, error) {
	return m.rules, nil
}

func TestOAuth_SSOSessionCookieDuration_RespectsSessionPolicy(t *testing.T) {
	_, tm, _, _ := setupOAuthControllerTest(t)

	// 1. Caso con política configurada a 45 minutos
	ctrl := &OAuthController{
		TokenManager: tm,
		AppService: &mockOAuthAppService{
			app: model.Application{
				ID:    1,
				AppID: util.AppIdPeakAuth,
			},
		},
		RuleService: &mockOAuthRuleService{
			rules: []model.ApplicationRules{
				{
					Code:  "SESSION_POLICY",
					Value: []byte(`{"token_expiration_minutes": 45}`),
				},
			},
		},
	}

	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	err := ctrl.setSSOSessionCookie(ctx, 1, "user@test.com", true, 1)
	if err != nil {
		t.Fatalf("setSSOSessionCookie falló inesperadamente: %v", err)
	}

	setCookie := w.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "peak_session=") {
		t.Fatalf("se esperaba cookie peak_session, obtenido: %s", setCookie)
	}
	// 45 minutos = 2700 segundos
	if !strings.Contains(setCookie, "Max-Age=2700") {
		t.Fatalf("se esperaba Max-Age=2700 para política de 45m, obtenido: %s", setCookie)
	}

	// 2. Caso por defecto (sin SESSION_POLICY): debe usar 15 minutos = 900 segundos
	ctrlDefault := &OAuthController{
		TokenManager: tm,
		AppService: &mockOAuthAppService{
			app: model.Application{
				ID:    1,
				AppID: util.AppIdPeakAuth,
			},
		},
		RuleService: &mockOAuthRuleService{
			rules: []model.ApplicationRules{},
		},
	}

	wDef := httptest.NewRecorder()
	ctxDef, _ := gin.CreateTestContext(wDef)
	ctxDef.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	err = ctrlDefault.setSSOSessionCookie(ctxDef, 1, "user@test.com", true, 1)
	if err != nil {
		t.Fatalf("setSSOSessionCookie default falló inesperadamente: %v", err)
	}

	setCookieDef := wDef.Header().Get("Set-Cookie")
	if !strings.Contains(setCookieDef, "Max-Age=900") {
		t.Fatalf("se esperaba Max-Age=900 para valor por defecto (15m), obtenido: %s", setCookieDef)
	}

	// 3. Caso inválido (duración fuera de rango): debe fallar fail-closed
	ctrlInvalid := &OAuthController{
		TokenManager: tm,
		AppService: &mockOAuthAppService{
			app: model.Application{
				ID:    1,
				AppID: util.AppIdPeakAuth,
			},
		},
		RuleService: &mockOAuthRuleService{
			rules: []model.ApplicationRules{
				{
					Code:  "SESSION_POLICY",
					Value: []byte(`{"token_expiration_minutes": 2}`),
				},
			},
		},
	}

	wInv := httptest.NewRecorder()
	ctxInv, _ := gin.CreateTestContext(wInv)
	ctxInv.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	err = ctrlInvalid.setSSOSessionCookie(ctxInv, 1, "user@test.com", true, 1)
	if err == nil || !strings.Contains(err.Error(), "menor al mínimo permitido") {
		t.Fatalf("se esperaba error fail-closed por duración < 5m, obtenido: %v", err)
	}
}

func TestOAuth_TokenEndpoint_ClientCredentialsGrant(t *testing.T) {
	r, tm, _, appRepo := setupOAuthControllerTest(t)

	// Registrar app de prueba
	appRepo.apps["service-app"] = &model.Application{
		ID:        20,
		AppID:     "service-app",
		Name:      "Microservice App",
		SecretKey: "correct-secret",
		IsActive:  true,
	}

	appRepo.apps["inactive-service"] = &model.Application{
		ID:        21,
		AppID:     "inactive-service",
		Name:      "Inactive Service",
		SecretKey: "correct-secret",
		IsActive:  false,
	}

	t.Run("Exitoso con body JSON y scopes", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","client_id":"service-app","client_secret":"correct-secret","scope":"service:read service:write"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("se esperaba HTTP 200, obtenido %d: %s", w.Code, w.Body.String())
		}

		var res map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("error parseando JSON: %v", err)
		}

		if res["token_type"] != "Bearer" {
			t.Errorf("se esperaba token_type Bearer, obtenido %v", res["token_type"])
		}
		if res["expires_in"] != float64(3600) {
			t.Errorf("se esperaba expires_in 3600, obtenido %v", res["expires_in"])
		}
		if res["scope"] != "service:read service:write" {
			t.Errorf("se esperaba scope 'service:read service:write', obtenido %v", res["scope"])
		}

		tokenStr, ok := res["access_token"].(string)
		if !ok || tokenStr == "" {
			t.Fatalf("access_token no devuelto o vacío")
		}

		// Validar token asimétrico emitido
		claims, err := tm.VerifyTokenForApp(tokenStr, "service-app")
		if err != nil {
			t.Fatalf("error verificando token para app: %v", err)
		}
		if claims.Subject != "service-app" {
			t.Errorf("se esperaba sub 'service-app', obtenido %s", claims.Subject)
		}
		if len(claims.Roles) != 2 || claims.Roles[0] != "service:read" || claims.Roles[1] != "service:write" {
			t.Errorf("claims.Roles inesperado: %v", claims.Roles)
		}
	})

	t.Run("Exitoso con Basic Auth header", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token?grant_type=client_credentials", nil)
		req.SetBasicAuth("service-app", "correct-secret")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("se esperaba HTTP 200, obtenido %d: %s", w.Code, w.Body.String())
		}

		var res map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res["access_token"] == nil {
			t.Fatalf("se esperaba access_token en respuesta")
		}
	})

	t.Run("Fallo por client_secret incorrecto", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","client_id":"service-app","client_secret":"wrong-secret"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("se esperaba HTTP 401, obtenido %d", w.Code)
		}
		if w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("se esperaba encabezado WWW-Authenticate en 401")
		}
	})

	t.Run("Fallo por aplicación inactiva", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","client_id":"inactive-service","client_secret":"correct-secret"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("se esperaba HTTP 401 para app inactiva, obtenido %d", w.Code)
		}
	})

	t.Run("Fallo por credenciales faltantes", func(t *testing.T) {
		body := `{"grant_type":"client_credentials"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("se esperaba HTTP 400 por credenciales faltantes, obtenido %d", w.Code)
		}
	})

	t.Run("Fallo por grant_type no soportado", func(t *testing.T) {
		body := `{"grant_type":"password","username":"foo","password":"bar"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("se esperaba HTTP 400, obtenido %d", w.Code)
		}
		var res map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res["error"] != "unsupported_grant_type" {
			t.Errorf("se esperaba error 'unsupported_grant_type', obtenido %v", res["error"])
		}
	})
}

type mockRuleServiceForOAuth struct {
	service.ApplicationRuleService
	rules []model.ApplicationRules
}

func (m *mockRuleServiceForOAuth) FindRulesByAppID(appID uint) ([]model.ApplicationRules, error) {
	return m.rules, nil
}

func (m *mockRuleServiceForOAuth) ValidateLogin(appID uint, userID uint) error {
	return nil
}

func TestOAuth_GetPublicRegister_RendersWhenPublic(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/oauth/register?client_id=client-portal&redirect_uri=https://portal.client.com/oauth/callback", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("se esperaba status 200 para registro público, obtenido: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Register") {
		t.Errorf("se esperaba renderizar template oauth_register, obtenido: %s", w.Body.String())
	}
}

func TestOAuth_PostPublicRegister_Success(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	secretPass := "SecureP@ss123!"
	form := url.Values{}
	form.Set("client_id", "client-portal")
	form.Set("redirect_uri", "https://portal.client.com/oauth/callback")
	form.Set("state", "xyz987")
	form.Set("first_name", "Jane")
	form.Set("last_name", "Doe")
	form.Set("email", "jane@client.com")
	form.Set("password", secretPass)
	form.Set("confirm_password", secretPass)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(w, req)

	// Cuenta verificada sin requerir email -> 303 redirect a /oauth/authorize
	if w.Code != http.StatusSeeOther {
		t.Fatalf("se esperaba status 303 See Other, obtenido: %d, body: %s", w.Code, w.Body.String())
	}

	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/oauth/authorize") {
		t.Errorf("se esperaba redirección a /oauth/authorize, obtenido: %s", location)
	}

	// Verificar cookie SSO peak_session
	var hasPeakSession bool
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "peak_session" {
			hasPeakSession = true
			break
		}
	}
	if !hasPeakSession {
		t.Errorf("se esperaba cookie peak_session para SSO")
	}
}

func TestOAuth_PostPublicRegister_PasswordMismatch(t *testing.T) {
	r, _, _, _ := setupOAuthControllerTest(t)

	form := url.Values{}
	form.Set("client_id", "client-portal")
	form.Set("redirect_uri", "https://portal.client.com/oauth/callback")
	form.Set("state", "xyz987")
	form.Set("first_name", "Jane")
	form.Set("last_name", "Doe")
	form.Set("email", "jane@client.com")
	form.Set("password", "Pass1#One")
	form.Set("confirm_password", "Pass2#Two")

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba status 400 Bad Request por mismatch, obtenido: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Las contraseñas no coinciden") {
		t.Errorf("se esperaba mensaje de error de coincidencia de contraseñas, obtenido: %s", w.Body.String())
	}
}

func TestOAuth_PostPublicRegister_RegistrationNotAllowed(t *testing.T) {
	mockRules := &mockRuleServiceForOAuth{
		rules: []model.ApplicationRules{
			{
				ApplicationID: 1,
				Code:          util.REGISTRATION_POLICY,
				Value:         []byte(`{"mode":"invitation"}`),
				IsActive:      true,
			},
		},
	}
	r, _, _, _ := setupOAuthControllerTestWithUserAndRules(t, nil, mockRules)

	form := url.Values{}
	form.Set("client_id", "client-portal")
	form.Set("redirect_uri", "https://portal.client.com/oauth/callback")
	form.Set("first_name", "Jane")
	form.Set("last_name", "Doe")
	form.Set("email", "jane@client.com")
	form.Set("password", "SecureP@ss123!")
	form.Set("confirm_password", "SecureP@ss123!")

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("se esperaba status 400 Bad Request, obtenido: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "El registro no está habilitado para esta aplicación") {
		t.Errorf("se esperaba mensaje de registro no habilitado, obtenido: %s", w.Body.String())
	}
}

func TestOAuth_OIDC_IDToken_And_UserInfo(t *testing.T) {
	userSvc := &testUserService{
		findUserFn: func(userID uint) (*model.User, error) {
			return &model.User{
				Email:        "oidc@client.com",
				IsActive:     true,
				IsVerified:   true,
				AuthzVersion: 0,
				Profile: model.Profile{
					FirstName: "Ada",
					LastName:  "Lovelace",
					AvatarURL: "https://cdn.example.com/ada.png",
				},
			}, nil
		},
	}

	r, tm, oauthRepo, _ := setupOAuthControllerTestWithUser(t, userSvc)
	userSvc.completeLoginFn = func(userID uint, publicAppID string, mfaCompleted bool) (response.TokenResponse, error) {
		tok, err := tm.GenerateToken(userID, "oidc@client.com", publicAppID, []string{"USER", "ADMIN"}, time.Hour, mfaCompleted, 0)
		if err != nil {
			return response.TokenResponse{}, err
		}
		return response.TokenResponse{
			AccessToken: tok,
			ExpiresIn:   3600,
		}, nil
	}

	// Registrar endpoint de discovery para validar userinfo_endpoint
	discCtrl := &DiscoveryController{TokenManager: tm}
	r.GET("/.well-known/openid-configuration", discCtrl.OpenIDConfiguration)

	sessionToken, err := tm.GenerateSSOSessionToken(42, "oidc@client.com", time.Hour, true, 0)
	if err != nil {
		t.Fatalf("error creando sesión SSO: %v", err)
	}
	oauthRepo.CreateConsent(&model.UserConsent{
		UserID:        42,
		ClientID:      "client-portal",
		ApplicationID: 10,
		GrantedAt:     time.Now(),
	})

	verifier := "oidc-verifier-12345678901234567890123456789012"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	// 1. Solicitar /oauth/authorize con scope="openid profile email" y nonce
	authReqURL := fmt.Sprintf("/oauth/authorize?client_id=client-portal&redirect_uri=%s&response_type=code&state=st-oidc&scope=%s&nonce=nonce-abc-999&code_challenge=%s&code_challenge_method=S256",
		url.QueryEscape("https://portal.client.com/oauth/callback"),
		url.QueryEscape("openid profile email"),
		url.QueryEscape(challenge),
	)
	wAuth := httptest.NewRecorder()
	reqAuth, _ := http.NewRequest(http.MethodGet, authReqURL, nil)
	reqAuth.AddCookie(&http.Cookie{Name: "peak_session", Value: sessionToken})
	r.ServeHTTP(wAuth, reqAuth)

	if wAuth.Code != http.StatusFound {
		t.Fatalf("se esperaba 302 en /oauth/authorize OIDC, obtenido %d", wAuth.Code)
	}
	cbParsed, _ := url.Parse(wAuth.Header().Get("Location"))
	code := cbParsed.Query().Get("code")
	if code == "" {
		t.Fatalf("no se recibió código OAuth")
	}

	// 2. Canjear en /oauth/token -> debe incluir id_token firmado con nonce y at_hash
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-portal"},
		"client_secret": {"client-portal-secret-12345"},
		"code":          {code},
		"redirect_uri":  {"https://portal.client.com/oauth/callback"},
		"code_verifier": {verifier},
	}
	wTok := httptest.NewRecorder()
	reqTok, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ServeHTTP(wTok, reqTok)

	if wTok.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 en /oauth/token, obtenido %d: %s", wTok.Code, wTok.Body.String())
	}

	var tokResp map[string]interface{}
	_ = json.Unmarshal(wTok.Body.Bytes(), &tokResp)
	accessToken, _ := tokResp["access_token"].(string)
	idToken, _ := tokResp["id_token"].(string)
	if idToken == "" {
		t.Fatalf("se esperaba id_token en respuesta OIDC cuando scope incluye openid: %+v", tokResp)
	}

	idClaims, err := tm.VerifyTokenForApp(idToken, "client-portal")
	if err != nil {
		t.Fatalf("error verificando id_token: %v", err)
	}
	if idClaims.TokenType != "id_token" {
		t.Errorf("se esperaba TokenType=id_token, obtenido %q", idClaims.TokenType)
	}
	if idClaims.Nonce != "nonce-abc-999" {
		t.Errorf("se esperaba nonce='nonce-abc-999', obtenido %q", idClaims.Nonce)
	}
	if idClaims.Email != "oidc@client.com" || idClaims.Name != "Ada Lovelace" {
		t.Errorf("claims de perfil inesperados en id_token: email=%q name=%q", idClaims.Email, idClaims.Name)
	}
	atSum := sha256.Sum256([]byte(accessToken))
	expectedAtHash := base64.RawURLEncoding.EncodeToString(atSum[:16])
	if idClaims.AtHash != expectedAtHash {
		t.Errorf("at_hash inválido: esperado %q, obtenido %q", expectedAtHash, idClaims.AtHash)
	}

	// 3. Consultar GET /oauth/userinfo con el access_token emitido
	wInfo := httptest.NewRecorder()
	reqInfo, _ := http.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	reqInfo.Header.Set("Authorization", "Bearer "+accessToken)
	r.ServeHTTP(wInfo, reqInfo)

	if wInfo.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 en /oauth/userinfo, obtenido %d: %s", wInfo.Code, wInfo.Body.String())
	}
	var userInfo map[string]interface{}
	_ = json.Unmarshal(wInfo.Body.Bytes(), &userInfo)
	if userInfo["sub"] != "42" || userInfo["email"] != "oidc@client.com" || userInfo["name"] != "Ada Lovelace" {
		t.Errorf("respuesta inesperada de /oauth/userinfo: %+v", userInfo)
	}

	// 4. Seguridad: un id_token o M2M token NO debe ser aceptado como Bearer en /oauth/userinfo
	wBad := httptest.NewRecorder()
	reqBad, _ := http.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	reqBad.Header.Set("Authorization", "Bearer "+idToken)
	r.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusUnauthorized {
		t.Fatalf("un id_token no debe ser aceptado como access_token en /oauth/userinfo, obtenido %d", wBad.Code)
	}

	// 5. Discovery expone userinfo_endpoint y scopes_supported
	wDisc := httptest.NewRecorder()
	reqDisc, _ := http.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	reqDisc.Host = "auth.example.com"
	r.ServeHTTP(wDisc, reqDisc)
	if wDisc.Code != http.StatusOK || !strings.Contains(wDisc.Body.String(), "/oauth/userinfo") {
		t.Fatalf("discovery no expone userinfo_endpoint: %s", wDisc.Body.String())
	}
}



