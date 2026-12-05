package app

import (
	"log"
	"os"
	"peak-auth/internal/auth"
	"peak-auth/internal/auth/broker"
	"peak-auth/internal/service"
	"peak-auth/internal/storage"
	"peak-auth/internal/store/repo"
	"peak-auth/internal/util"
	"peak-auth/internal/webhook"
	"time"

	"gorm.io/gorm"
)

type App struct {
	DB             *gorm.DB
	UserService    service.UserService
	AppService     service.ApplicationService
	SetupService   service.SetupService
	RuleService    service.ApplicationRuleService
	UserRepo       repo.UserRepository
	UarRepo        repo.UserApplicationRoleRepository
	AppRepo        repo.ApplicationRepository
	ThemeRepo      repo.ApplicationThemeRepository
	StorageService storage.StorageService
	TokenManager   *auth.JWTManager
	RoleService    service.RoleService
	EmailService   *service.EmailService
	MfaService     service.MfaService
	OAuthService   service.OAuthService
	HealthService  service.HealthService
	SessionService service.SessionService
	AuditRepo      repo.AuditRepository
	AuditService   service.AuditService
	BrokerService  service.BrokerService
	BrokerRegistry *broker.Registry
	IdentityRepo   repo.UserIdentityRepository
}

func NewApp(db *gorm.DB, jwtManager *auth.JWTManager) *App {
	// Validar que la clave de encriptación MFA esté configurada antes de arrancar
	if _, err := util.GetMfaEncryptionKey(); err != nil {
		log.Fatalf("Error crítico al inicializar la aplicación: %v", err)
	}

	// Setup service para primer bootstrap (token y servicio se inicializarán después)
	setupToken := os.Getenv("SETUP_TOKEN")
	// 1. Inicializar Repositorios
	userRepo := repo.NewUserRepository(db)
	roleRepo := repo.NewRoleRepository(db)
	uarRepo := repo.NewUserApplicationRoleRepository(db)
	appRepo := repo.NewApplicationRepository(db)
	themeRepo := repo.NewApplicationThemeRepository(db)
	ruleRepo := repo.NewApplicationRuleRepository(db)
	emailRepo := repo.NewEmailVerificationRepository(db)
	passRepo := repo.NewPasswordResetRepository(db)
	setupRepo := repo.NewSetupRepository(db)
	refreshRepo := repo.NewRefreshTokenRepository(db)
	mfaRepo := repo.NewMfaRepository(db)
	oauthRepo := repo.NewOAuthRepository(db)
	txManager := repo.NewTransactionManager(db)
	mfaAttemptRepo := repo.NewMfaAttemptRepository(db)
	healthRepo := repo.NewHealthRepository(db)
	auditRepo := repo.NewAuditRepository(db)

	// Inicializar Storage Service para uploads (logos, avatares, favicons)
	storageService, err := storage.NewStorageService()
	if err != nil {
		log.Fatalf("Error crítico al inicializar servicio de almacenamiento: %v", err)
	}

	// Initialize MFA attempt tracking with database backend
	service.InitMfaAttemptTracking(mfaAttemptRepo)

	// 2. Inicializar Servicios inyectando los repos
	ruleService := service.NewApplicationRuleService(ruleRepo, uarRepo, roleRepo, appRepo)

	emailService := service.NewEmailService()
	appService := service.NewApplicationService(appRepo, userRepo, roleRepo, uarRepo, txManager, emailService, passRepo, refreshRepo, themeRepo)
	mfaService := service.NewMfaService(mfaRepo, userRepo, txManager)
	userService := service.NewUserService(userRepo, roleRepo, uarRepo, appRepo, ruleService, jwtManager, emailRepo, passRepo, emailService, refreshRepo, txManager)
	setupService := service.NewSetupService(setupRepo, setupToken, txManager)
	roleService := service.NewRoleService(roleRepo, ruleRepo)
	oauthService := service.NewOAuthService(oauthRepo, appRepo)
	healthService := service.NewHealthService(healthRepo, jwtManager)
	sessionService := service.NewSessionService(refreshRepo, oauthRepo, appRepo)
	auditService := service.NewAuditService(auditRepo, userRepo, roleRepo, appRepo)

	// Inicializar Identity Brokering (Social Login)
	identityRepo := repo.NewUserIdentityRepository(db)
	brokerConfig := broker.LoadConfigFromEnv()
	brokerRegistry := broker.NewRegistry(brokerConfig)
	brokerSecret := os.Getenv("BROKER_STATE_SECRET")
	if brokerSecret == "" {
		brokerSecret = os.Getenv("MFA_ENCRYPTION_KEY")
		if brokerSecret == "" {
			brokerSecret = setupToken
		}
	}
	brokerService := service.NewBrokerService(identityRepo, userRepo, roleRepo, uarRepo, appRepo, ruleService, jwtManager, brokerRegistry, brokerSecret, txManager)

	// 3. Iniciar Tareas en Segundo Plano
	oauthService.StartCleanupTask(10 * time.Minute)
	webhook.InitFromEnv()

	return &App{
		DB:             db,
		UserService:    userService,
		AppService:     appService,
		SetupService:   setupService,
		RuleService:    ruleService,
		TokenManager:   jwtManager,
		UserRepo:       userRepo,
		UarRepo:        uarRepo,
		AppRepo:        appRepo,
		ThemeRepo:      themeRepo,
		StorageService: storageService,
		RoleService:    roleService,
		EmailService:   emailService,
		MfaService:     mfaService,
		OAuthService:   oauthService,
		HealthService:  healthService,
		SessionService: sessionService,
		AuditRepo:      auditRepo,
		AuditService:   auditService,
		BrokerService:  brokerService,
		BrokerRegistry: brokerRegistry,
		IdentityRepo:   identityRepo,
	}
}
