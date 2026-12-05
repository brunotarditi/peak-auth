package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"peak-auth/internal/api/response"
	"peak-auth/internal/store/model"
	"peak-auth/internal/util"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type mockUserRepoForIntrospect struct {
	users map[uint]model.User
}

func (m *mockUserRepoForIntrospect) FindAll() ([]model.User, error) { return nil, nil }
func (m *mockUserRepoForIntrospect) CreateWithProfile(user *model.User, profile *model.Profile) error {
	return nil
}
func (m *mockUserRepoForIntrospect) VerifyUserEmail(userID uint, verificationID uint) error {
	return nil
}
func (m *mockUserRepoForIntrospect) VerifyUserEmailByToken(tokenHash []byte) (uint, uint, error) {
	return 0, 0, nil
}
func (m *mockUserRepoForIntrospect) FindByEmail(email string) (model.User, error) {
	return model.User{}, gorm.ErrRecordNotFound
}
func (m *mockUserRepoForIntrospect) FindById(id uint) (model.User, error) {
	if u, ok := m.users[id]; ok {
		return u, nil
	}
	return model.User{}, gorm.ErrRecordNotFound
}
func (m *mockUserRepoForIntrospect) UpdateColumn(column string, value interface{}, id uint) error {
	return nil
}
func (m *mockUserRepoForIntrospect) LockUserForUpdate(userID uint) error              { return nil }
func (m *mockUserRepoForIntrospect) UpdateAvatar(userID uint, avatarURL string) error { return nil }
func (m *mockUserRepoForIntrospect) UpdateProfile(userID uint, firstName, lastName string, birthDate time.Time, avatarURL string) error {
	return nil
}

func TestIntrospectController_UserAndM2MTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tm := newTestJWTManager(t)

	userRepo := &mockUserRepoForIntrospect{
		users: map[uint]model.User{
			42: {
				Model:        gorm.Model{ID: 42},
				Email:        "user@peak.test",
				IsActive:     true,
				IsVerified:   true,
				AuthzVersion: 2,
			},
		},
	}

	ctrl := &IntrospectController{
		TokenManager: tm,
		UserRepo:     userRepo,
	}

	makeRouter := func(authApp model.Application) *gin.Engine {
		r := gin.New()
		r.POST("/api/v1/introspect", func(c *gin.Context) {
			c.Set("app", authApp)
			c.Set("app_id", authApp.ID)
			ctrl.Introspect(c)
		})
		return r
	}

	serviceApp := model.Application{
		Model:    gorm.Model{ID: 10},
		AppID:    "billing-service",
		IsActive: true,
	}
	otherApp := model.Application{
		Model:    gorm.Model{ID: 11},
		AppID:    "inventory-service",
		IsActive: true,
	}

	t.Run("M2M client_credentials token returns active=true for owning app (SEC-07b)", func(t *testing.T) {
		m2mToken, err := tm.GenerateClientCredentialsToken("billing-service", []string{"invoices:read", "invoices:write"}, time.Hour)
		if err != nil {
			t.Fatalf("error generando token M2M: %v", err)
		}

		body, _ := json.Marshal(map[string]string{"token": m2mToken})
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/v1/introspect", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		makeRouter(serviceApp).ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("se esperaba 200 OK, obtenido %d", w.Code)
		}

		var resp response.IntrospectResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("error decodificando respuesta: %v", err)
		}
		if !resp.Active {
			t.Fatalf("se esperaba active=true para token M2M propio, obtenido false")
		}
		if resp.Sub != "billing-service" || resp.ClientID != "billing-service" {
			t.Errorf("sub/client_id inesperados: sub=%q client_id=%q", resp.Sub, resp.ClientID)
		}
		if resp.Scope != "invoices:read invoices:write" {
			t.Errorf("scope inesperado: %q", resp.Scope)
		}
	})

	t.Run("M2M token introspected by different app returns active=false", func(t *testing.T) {
		m2mToken, _ := tm.GenerateClientCredentialsToken("billing-service", []string{"invoices:read"}, time.Hour)
		body, _ := json.Marshal(map[string]string{"token": m2mToken})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/v1/introspect", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		makeRouter(otherApp).ServeHTTP(w, req)

		var resp response.IntrospectResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.Active {
			t.Fatalf("no se debe revelar active=true a otra aplicación distinta de la audiencia")
		}
	})

	t.Run("User access token returns active=true", func(t *testing.T) {
		userToken, _ := tm.GenerateToken(42, "user@peak.test", "billing-service", []string{"USER"}, time.Hour, true, 2)
		body, _ := json.Marshal(map[string]string{"token": userToken})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/v1/introspect", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		makeRouter(serviceApp).ServeHTTP(w, req)

		var resp response.IntrospectResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if !resp.Active || resp.Sub != "42" {
			t.Fatalf("se esperaba active=true y sub=42 para usuario válido, obtenido %+v", resp)
		}
	})

	t.Run("SSO session token is rejected by introspect (SEC-05)", func(t *testing.T) {
		peakApp := model.Application{Model: gorm.Model{ID: 1}, AppID: util.AppIdPeakAuth, IsActive: true}
		ssoToken, _ := tm.GenerateSSOSessionToken(42, "user@peak.test", time.Hour, true, 2)
		body, _ := json.Marshal(map[string]string{"token": ssoToken})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "/api/v1/introspect", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		makeRouter(peakApp).ServeHTTP(w, req)

		var resp response.IntrospectResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.Active {
			t.Fatalf("un token sso_session nunca debe ser reportado como access token activo")
		}
	})
}
