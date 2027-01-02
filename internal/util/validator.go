package util

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

var (
	reUpper  = regexp.MustCompile(`[A-Z]`)
	reLower  = regexp.MustCompile(`[a-z]`)
	reNumber = regexp.MustCompile(`[0-9]`)
	reSymbol = regexp.MustCompile(`[^A-Za-z0-9]`)
)

type RegistrationPolicy struct {
	Mode                     string `json:"mode"`
	RequireEmailVerification bool   `json:"require_email_verification"`
	DefaultRole              string `json:"default_role"`
}

type PasswordPolicy struct {
	MinLength        int  `json:"min_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase,omitempty"` // Opt-in: las reglas existentes no lo definen
	RequireNumbers   bool `json:"require_numbers"`
	RequireSymbols   bool `json:"require_symbols"`
	ExpirationDays   int  `json:"expiration_days"`
}

// DefaultPasswordPolicy retorna la política base aplicada cuando no existe una regla PWD_POLICY.
// Debe mantenerse sincronizada con ValidateMinimumPasswordPolicy.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength:        8,
		RequireUppercase: true,
		RequireNumbers:   true,
		RequireSymbols:   true,
	}
}

// ParsePasswordPolicy decodifica el valor JSON de una regla PWD_POLICY.
func ParsePasswordPolicy(raw []byte) (*PasswordPolicy, error) {
	var r PasswordPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid %s rule: %w", PWD_POLICY, err)
	}
	return &r, nil
}

type SessionPolicy struct {
	TokenExpirationMinutes int `json:"token_expiration_minutes"`
	MaxFailedLogins        int `json:"max_failed_logins"`
}

type AuthzPolicy struct {
	EnableRoles bool `json:"enable_roles"`
}

type MfaPolicy struct {
	Mode string `json:"mode"` // "OPTIONAL", "REQUIRED", "DISABLED"
}

type CorsPolicy struct {
	AllowedOrigins []string `json:"allowed_origins"`
	AllowedMethods []string `json:"allowed_methods"`
	AllowedHeaders []string `json:"allowed_headers"`
	ExposeHeaders  []string `json:"expose_headers,omitempty"`
	MaxAge         int      `json:"max_age"`
}

type CloudflareCorsRule struct {
	AllowedOrigins []string `json:"AllowedOrigins"`
	AllowedMethods []string `json:"AllowedMethods"`
	AllowedHeaders []string `json:"AllowedHeaders,omitempty"`
	ExposeHeaders  []string `json:"ExposeHeaders,omitempty"`
	MaxAgeSeconds  int      `json:"MaxAgeSeconds,omitempty"`
}

// ValidateRegistrationPolicy parses the policy and validates whether self register is allowed.
// Returns the parsed policy to allow retrieving the DefaultRole or Verification rule.
func ValidateRegistrationPolicy(raw []byte) (*RegistrationPolicy, error) {
	var r RegistrationPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid %s rule: %w", REGISTRATION_POLICY, err)
	}
	if r.Mode != "public" {
		return nil, fmt.Errorf("el registro público está deshabilitado para esta aplicación")
	}
	return &r, nil
}

// ParseRegistrationPolicy simply returns the policy struct without enforcing logic (used merely for reading).
func ParseRegistrationPolicy(raw []byte) (*RegistrationPolicy, error) {
	var r RegistrationPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid %s rule: %w", REGISTRATION_POLICY, err)
	}
	return &r, nil
}

// ValidatePasswordLength garantiza que la contraseña no exceda el límite de bcrypt.
func ValidatePasswordLength(password string) error {
	if len(password) > BcryptMaxPasswordBytes {
		return fmt.Errorf("la contraseña no puede superar los %d caracteres", BcryptMaxPasswordBytes)
	}
	return nil
}

// ValidatePasswordPolicy checks if a plaintext password satisfies the configured constraints.
func ValidatePasswordPolicy(raw []byte, password string) error {
	var r PasswordPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("invalid PWD_POLICY rule: %w", err)
	}

	if err := ValidatePasswordLength(password); err != nil {
		return err
	}

	if r.MinLength > 0 && len(password) < r.MinLength {
		return fmt.Errorf("la contraseña debe tener al menos %d caracteres", r.MinLength)
	}
	if r.RequireUppercase && !reUpper.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos una letra mayúscula")
	}
	if r.RequireLowercase && !reLower.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos una letra minúscula")
	}
	if r.RequireNumbers && !reNumber.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos un dígito")
	}
	if r.RequireSymbols && !reSymbol.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos un símbolo")
	}
	return nil
}

// IsPasswordExpired determina si la contraseña de un usuario ha expirado según la política configurada.
func IsPasswordExpired(raw []byte, passwordChangedAt *time.Time, userCreatedAt time.Time) bool {
	if len(raw) == 0 {
		return false
	}
	var r PasswordPolicy
	if err := json.Unmarshal(raw, &r); err != nil || r.ExpirationDays <= 0 {
		return false
	}

	refTime := userCreatedAt
	if passwordChangedAt != nil && !passwordChangedAt.IsZero() {
		refTime = *passwordChangedAt
	}

	return time.Since(refTime) > time.Duration(r.ExpirationDays)*24*time.Hour
}

// ParseSessionPolicy extracts session configuration rules such as token expiration
func ParseSessionPolicy(raw []byte) (*SessionPolicy, error) {
	var r SessionPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid SESSION_POLICY rule: %w", err)
	}
	return &r, nil
}

// ValidateSessionPolicy parses the session policy and ensures token_expiration_minutes is within valid bounds.
func ValidateSessionPolicy(raw []byte) (*SessionPolicy, error) {
	sess, err := ParseSessionPolicy(raw)
	if err != nil {
		return nil, err
	}
	if sess.TokenExpirationMinutes < MinTokenExpirationMinutes {
		return nil, fmt.Errorf("la duración del token (%d minutos) es menor al mínimo permitido (%d minutos)", sess.TokenExpirationMinutes, MinTokenExpirationMinutes)
	}
	if sess.TokenExpirationMinutes > MaxTokenExpirationMinutes {
		return nil, fmt.Errorf("la duración del token (%d minutos) excede el máximo permitido (%d minutos)", sess.TokenExpirationMinutes, MaxTokenExpirationMinutes)
	}
	return sess, nil
}

// ParseAuthzPolicy extracts authorization constraints
func ParseAuthzPolicy(raw []byte) (*AuthzPolicy, error) {
	var r AuthzPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid %s rule: %w", AUTHZ_POLICY, err)
	}
	return &r, nil
}

// ParseMfaPolicy extracts MFA constraints
func ParseMfaPolicy(raw []byte) (*MfaPolicy, error) {
	var r MfaPolicy
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("invalid MFA_POLICY rule: %w", err)
	}
	return &r, nil
}

// ParseCorsPolicy extrae la configuración de CORS, soportando tanto formato Cloudflare (PascalCase / array) como Peak Auth (snake_case)
func ParseCorsPolicy(raw []byte) (*CorsPolicy, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" || string(trimmed) == "[]" {
		return nil, nil
	}

	// 1. Formato array de Cloudflare: [ { "AllowedOrigins": [...] } ]
	var cfRules []CloudflareCorsRule
	if err := json.Unmarshal(trimmed, &cfRules); err == nil && len(cfRules) > 0 {
		p := &CorsPolicy{
			AllowedOrigins: []string{},
			AllowedMethods: []string{},
			AllowedHeaders: []string{},
			ExposeHeaders:  []string{},
			MaxAge:         7200,
		}
		for _, r := range cfRules {
			p.AllowedOrigins = append(p.AllowedOrigins, r.AllowedOrigins...)
			p.AllowedMethods = append(p.AllowedMethods, r.AllowedMethods...)
			p.AllowedHeaders = append(p.AllowedHeaders, r.AllowedHeaders...)
			p.ExposeHeaders = append(p.ExposeHeaders, r.ExposeHeaders...)
			if r.MaxAgeSeconds > 0 {
				p.MaxAge = r.MaxAgeSeconds
			}
		}
		if len(p.AllowedMethods) == 0 {
			p.AllowedMethods = []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}
		}
		return p, nil
	}

	// 2. Formato objeto único de Cloudflare: { "AllowedOrigins": [...] }
	var singleCf CloudflareCorsRule
	if err := json.Unmarshal(trimmed, &singleCf); err == nil && len(singleCf.AllowedOrigins) > 0 {
		p := &CorsPolicy{
			AllowedOrigins: singleCf.AllowedOrigins,
			AllowedMethods: singleCf.AllowedMethods,
			AllowedHeaders: singleCf.AllowedHeaders,
			ExposeHeaders:  singleCf.ExposeHeaders,
			MaxAge:         singleCf.MaxAgeSeconds,
		}
		if len(p.AllowedMethods) == 0 {
			p.AllowedMethods = []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}
		}
		if p.MaxAge <= 0 {
			p.MaxAge = 7200
		}
		return p, nil
	}

	// 3. Formato estándar Peak Auth (snake_case)
	var r CorsPolicy
	if err := json.Unmarshal(trimmed, &r); err != nil {
		return nil, fmt.Errorf("invalid %s rule: %w", CORS_POLICY, err)
	}
	if len(r.AllowedMethods) == 0 {
		r.AllowedMethods = []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}
	}
	if r.MaxAge <= 0 {
		r.MaxAge = 7200
	}
	return &r, nil
}

// FormatCorsAsCloudflareJSON formatea una CorsPolicy con la estructura estándar de Cloudflare R2
func FormatCorsAsCloudflareJSON(p *CorsPolicy) string {
	if p == nil || len(p.AllowedOrigins) == 0 {
		return "[]"
	}
	headers := p.AllowedHeaders
	if len(headers) == 0 {
		headers = []string{"*"}
	}
	methods := p.AllowedMethods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}
	}
	maxAge := p.MaxAge
	if maxAge <= 0 {
		maxAge = 7200
	}
	rule := CloudflareCorsRule{
		AllowedOrigins: p.AllowedOrigins,
		AllowedMethods: methods,
		AllowedHeaders: headers,
		ExposeHeaders:  p.ExposeHeaders,
		MaxAgeSeconds:  maxAge,
	}
	b, err := json.MarshalIndent([]CloudflareCorsRule{rule}, "", "  ")
	if err != nil {
		return "[]"
	}
	return string(b)
}


// ValidatePasswordStrength checks a password against hardcoded best practices (for root/setup)
func ValidatePasswordStrength(password string) bool {
	if len(password) < 8 || len(password) > BcryptMaxPasswordBytes {
		return false
	}
	return reUpper.MatchString(password) &&
		reLower.MatchString(password) &&
		reNumber.MatchString(password) &&
		reSymbol.MatchString(password)
}

// ValidateMinimumPasswordPolicy enforces a baseline password policy when no active PWD_POLICY exists.
// This prevents weak passwords from being set during password reset or other operations when
// application rules are missing, deactivated, or misconfigured.
// This enforces the same baseline complexity as the default PWD_POLICY to ensure consistent
// security requirements across all password-setting paths.
func ValidateMinimumPasswordPolicy(password string) error {
	if err := ValidatePasswordLength(password); err != nil {
		return err
	}

	// Enforce the same baseline requirements as the default PWD_POLICY:
	// min_length: 8, require_uppercase: true, require_numbers: true, require_symbols: true
	if len(password) < 8 {
		return fmt.Errorf("la contraseña debe tener al menos 8 caracteres")
	}

	if !reUpper.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos una letra mayúscula")
	}

	if !reNumber.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos un dígito")
	}

	if !reSymbol.MatchString(password) {
		return fmt.Errorf("la contraseña debe contener al menos un símbolo")
	}

	return nil
}
