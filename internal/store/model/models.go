package model

import (
	"time"

	"gorm.io/gorm"
)

type Application struct {
	gorm.Model
	Name        string `gorm:"type:varchar(100);uniqueIndex;not null" json:"name"`
	Description string `gorm:"type:varchar(255)" json:"description"`
	AppID       string `gorm:"type:varchar(255);uniqueIndex;not null" json:"app_id"`
	SecretKey   string `gorm:"type:varchar(255);not null" json:"-"`
	RedirectURL string `gorm:"type:varchar(255)" json:"redirect_url"`
	IsActive    bool              `gorm:"default:true" json:"is_active"`
	OwnerID     *uint             `gorm:"index" json:"owner_id"`
	Owner       *User             `gorm:"foreignKey:OwnerID" json:"owner,omitempty"`
	Theme       *ApplicationTheme `gorm:"foreignKey:ApplicationID" json:"theme,omitempty"`
}

type ApplicationTheme struct {
	gorm.Model
	ApplicationID  uint        `gorm:"uniqueIndex;not null" json:"application_id"`
	Application    Application `gorm:"foreignKey:ApplicationID" json:"-"`
	LogoURL        string      `gorm:"type:varchar(512)" json:"logo_url"`
	FaviconURL     string      `gorm:"type:varchar(512)" json:"favicon_url"`
	PrimaryColor   string      `gorm:"type:varchar(20)" json:"primary_color"` // ej: "#2563eb"
	CustomTitle    string      `gorm:"type:varchar(100)" json:"custom_title"`
	CustomSubtitle string      `gorm:"type:varchar(255)" json:"custom_subtitle"`
	TermsURL       string      `gorm:"type:varchar(512)" json:"terms_url"`
	PrivacyURL     string      `gorm:"type:varchar(512)" json:"privacy_url"`
}

type ApplicationRules struct {
	gorm.Model
	ApplicationID uint        `gorm:"index;not null"`
	Application   Application `gorm:"foreignKey:ApplicationID"`
	Code          string      `gorm:"type:varchar(50);index"` // ej: "SELF_REGISTER", "PWD_STRENGTH"
	Value         []byte      `gorm:"type:jsonb"`             // Configuración de la regla
	IsActive      bool        `gorm:"default:true"`
}

type EmailVerification struct {
	gorm.Model
	UserID        uint
	ApplicationID uint
	User          User        `gorm:"foreignKey:UserID"`
	Application   Application `gorm:"foreignKey:ApplicationID"`
	TokenHash     []byte      `gorm:"index;not null"`
	ExpiresAt     time.Time
	UsedAt        *time.Time
}

type PasswordReset struct {
	gorm.Model
	UserID        uint
	ApplicationID uint
	User          User        `gorm:"foreignKey:UserID"`
	Application   Application `gorm:"foreignKey:ApplicationID"`
	TokenHash     []byte      `gorm:"index;not null"`
	ExpiresAt     time.Time
	UsedAt        *time.Time
}

type Profile struct {
	gorm.Model
	UserID    uint      `gorm:"uniqueIndex"`
	FirstName string    `gorm:"type:varchar(50)" json:"first_name"`
	LastName  string    `gorm:"type:varchar(50)" json:"last_name"`
	BirthDate time.Time `json:"birth_date"`
	AvatarURL string    `gorm:"type:varchar(255)" json:"avatar_url"`
}

type RefreshToken struct {
	gorm.Model
	UserID        uint
	ApplicationID uint
	Application   Application `gorm:"foreignKey:ApplicationID"`
	Token         string      `gorm:"uniqueIndex;not null"`
	ExpiresAt     time.Time
	MfaCompleted  bool   `gorm:"default:false"`
	IPAddress     string `gorm:"type:varchar(45)"`
	UserAgent     string `gorm:"type:varchar(512)"`
	DeviceType    string `gorm:"type:varchar(50)"`
	LastUsedAt    time.Time
}

type Role struct {
	gorm.Model
	Name string `gorm:"type:varchar(100);index:idx_role_name_app,unique;index:idx_role_name_global,unique,where:application_id IS NULL AND deleted_at IS NULL;not null"`
	// ApplicationID define el alcance del rol:
	//   - nil  -> rol GLOBAL del sistema (ROOT, ADMIN, USER), visible para todas las apps.
	//   - !nil -> rol PROPIO de una aplicación, visible/asignable solo dentro de esa app.
	ApplicationID *uint        `gorm:"index:idx_role_name_app,unique"`
	Application   *Application `gorm:"foreignKey:ApplicationID"`
	IsDefault     bool         `gorm:"default:false"`
}

type User struct {
	gorm.Model
	Password          string     `gorm:"type:varchar(255);not null" json:"-"`
	Email             string     `gorm:"type:varchar(100);not null;unique" json:"email"`
	IsActive          bool       `gorm:"default:true" json:"is_active"`
	IsVerified        bool       `gorm:"default:false" json:"is_verified"`
	FailedLogins      uint       `gorm:"default:0" json:"failed_logins"`
	MfaEnabled        bool       `gorm:"default:false" json:"mfa_enabled"`
	LastLogin         time.Time  `json:"last_login"`
	PasswordChangedAt *time.Time `json:"password_changed_at,omitempty"`
	AuthzVersion      uint       `gorm:"default:0;not null;index" json:"-"` // Incremented on revocation to invalidate existing tokens
	Profile           Profile    `gorm:"foreignKey:UserID"`
}

type UserApplicationRole struct {
	gorm.Model
	UserID          uint        `gorm:"uniqueIndex:idx_uar_unique,where:deleted_at IS NULL;not null"`
	ApplicationID   uint        `gorm:"uniqueIndex:idx_uar_unique,where:deleted_at IS NULL;not null"`
	RoleID          uint        `gorm:"uniqueIndex:idx_uar_unique,where:deleted_at IS NULL;not null"`
	User            User        `gorm:"foreignKey:UserID"`
	Application     Application `gorm:"foreignKey:ApplicationID"`
	Role            Role        `gorm:"foreignKey:RoleID"`
	AccessStartsAt  *time.Time  `gorm:"index" json:"access_starts_at,omitempty"`
	AccessExpiresAt *time.Time  `gorm:"index" json:"access_expires_at,omitempty"`
}

// UserMfaCredential almacena las credenciales MFA del usuario (TOTP o WebAuthn).
type UserMfaCredential struct {
	gorm.Model
	UserID       uint    `gorm:"not null;index" json:"user_id"`
	Type         string  `gorm:"type:varchar(20);not null" json:"type"`                                                                           // "TOTP" o "WEBAUTHN"
	Name         string  `gorm:"type:varchar(100)" json:"name"`                                                                                   // Ej: "Google Authenticator", "Mi YubiKey"
	Secret       string  `gorm:"type:text;not null" json:"-"`                                                                                     // TOTP: AES-256-GCM encrypted secret; WebAuthn: credential JSON
	CredentialID *string `gorm:"type:varchar(512);uniqueIndex:idx_credential_id,where:credential_id IS NOT NULL AND deleted_at IS NULL" json:"-"` // WebAuthn credential ID (base64), unique to prevent replay registration
	IsActive     bool    `gorm:"default:false" json:"is_active"`                                                                                  // Se activa tras la primera verificación exitosa
	User         User    `gorm:"foreignKey:UserID" json:"-"`
}

// UserRecoveryCode almacena los códigos de recuperación hasheados del usuario.
type UserRecoveryCode struct {
	gorm.Model
	UserID   uint   `gorm:"not null;index" json:"user_id"`
	CodeHash string `gorm:"type:varchar(255);not null" json:"-"` // SHA-256 hash (con prefijo sha256: o legacy bcrypt)
	IsUsed   bool   `gorm:"default:false" json:"is_used"`
	User     User   `gorm:"foreignKey:UserID" json:"-"`
}

// OAuthCode almacena los códigos de autorización de corta vida para el flujo OAuth2.
type OAuthCode struct {
	gorm.Model
	Code                string    `gorm:"type:varchar(100);uniqueIndex;not null"`
	UserID              uint      `gorm:"not null;index"`
	ClientID            string    `gorm:"type:varchar(255);not null"`
	RedirectURI         string    `gorm:"type:text;not null"`
	ExpiresAt           time.Time `gorm:"index;not null"`
	CodeChallenge       string    `gorm:"type:varchar(255)"`
	CodeChallengeMethod string    `gorm:"type:varchar(20)"`
	Scope               string    `gorm:"type:varchar(255)"`
	Nonce               string    `gorm:"type:varchar(255)"`
	MfaCompleted        bool      `gorm:"default:false;not null"`
	User                User      `gorm:"foreignKey:UserID"`
}

// Migration registra los scripts de migraciones SQL ya ejecutados
type Migration struct {
	ID        uint   `gorm:"primaryKey"`
	Name      string `gorm:"type:varchar(255);uniqueIndex;not null"`
	CreatedAt time.Time
}

// MfaAttemptTracker tracks failed MFA attempts per challenge/token in the database
// to enforce rate limits consistently across all application instances
type MfaAttemptTracker struct {
	gorm.Model
	ChallengeKey   string    `gorm:"type:varchar(255);uniqueIndex;not null;index"` // Unique identifier for the MFA challenge/token
	UserID         uint      `gorm:"not null;index"`                               // User attempting MFA
	FailedAttempts int       `gorm:"default:0;not null"`                           // Number of failed attempts
	Locked         bool      `gorm:"default:false;not null;index"`                 // Whether this challenge is locked
	ExpiresAt      time.Time `gorm:"index;not null"`                               // When this tracker expires
	User           User      `gorm:"foreignKey:UserID"`
}

// UserConsent tracks user authorization grants to OAuth clients
// to prevent silent authorization without explicit user approval
type UserConsent struct {
	gorm.Model
	UserID        uint        `gorm:"uniqueIndex:idx_user_client_consent;not null;index"`
	ClientID      string      `gorm:"type:varchar(255);uniqueIndex:idx_user_client_consent;not null;index"`
	ApplicationID uint        `gorm:"not null;index"`
	User          User        `gorm:"foreignKey:UserID"`
	Application   Application `gorm:"foreignKey:ApplicationID"`
	GrantedAt     time.Time   `gorm:"not null"`
	ExpiresAt     *time.Time  `gorm:"index"` // Optional: consent can expire after a period
}

// AuditLog mapea la tabla central audit_logs generada por triggers en PostgreSQL
type AuditLog struct {
	ID         int64     `gorm:"primaryKey;column:id" json:"id"`
	SchemaName string    `gorm:"column:schema_name;type:varchar(100);not null" json:"schema_name"`
	TableName  string    `gorm:"column:table_name;type:varchar(100);not null;index:idx_audit_logs_record,priority:1" json:"table_name"`
	RecordID   string    `gorm:"column:record_id;type:text;index:idx_audit_logs_record,priority:2" json:"record_id"`
	Action     string    `gorm:"column:action;type:varchar(10);not null" json:"action"`
	ChangedBy  string    `gorm:"column:changed_by;type:text" json:"changed_by"`
	OldData    string    `gorm:"column:old_data;type:jsonb" json:"old_data"`
	NewData    string    `gorm:"column:new_data;type:jsonb" json:"new_data"`
	CreatedAt  time.Time `gorm:"column:created_at;index:idx_audit_logs_created_at,sort:desc" json:"created_at"`
}

type AuditFilter struct {
	TableName string
	Action    string
	ChangedBy string
	StartDate *time.Time
	EndDate   *time.Time
	Page      int
	Limit     int
}

// UserIdentity almacena identidades federadas externas vinculadas a usuarios (Social Login / Identity Brokering)
type UserIdentity struct {
	gorm.Model
	UserID         uint      `gorm:"index;not null" json:"user_id"`
	User           User      `gorm:"foreignKey:UserID" json:"-"`
	Provider       string    `gorm:"type:varchar(50);index:idx_provider_user,unique;not null" json:"provider"` // ej: "google", "github"
	ProviderUserID string    `gorm:"type:varchar(255);index:idx_provider_user,unique;not null" json:"provider_user_id"`
	Email          string    `gorm:"type:varchar(100);index;not null" json:"email"`
	AvatarURL      string    `gorm:"type:varchar(512)" json:"avatar_url"`
	LastLoginAt    time.Time `json:"last_login_at"`
}
