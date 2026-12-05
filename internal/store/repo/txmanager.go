package repo

import (
	"strings"

	"gorm.io/gorm"
)

type TxRepository interface {
	Users() UserRepository
	Apps() ApplicationRepository
	Roles() RoleRepository
	UAR() UserApplicationRoleRepository
	PasswordResets() PasswordResetRepository
	Rules() ApplicationRuleRepository
	EmailVerifications() EmailVerificationRepository
	RefreshTokens() RefreshTokenRepository
	Mfa() MfaRepository
	Identities() UserIdentityRepository
}

type TransactionManager interface {
	WithinTransaction(fn func(tx TxRepository) error) error
}

func NewTransactionManager(db *gorm.DB) TransactionManager {
	return &transactionManager{db: db}
}

// Esta es la implementación que agrupa todo
type unitOfWork struct {
	db *gorm.DB
}

type actorSetter interface {
	setActor(actor string) error
}

// SetTransactionActor propaga el identificador del actor a la variable de sesión local
// de PostgreSQL (set_config('app.current_user', actor, true), equivalente seguro de SET LOCAL)
// para que los triggers de auditoría registren quién ejecutó la mutación en audit_logs.changed_by.
func SetTransactionActor(tx TxRepository, actor string) error {
	actor = strings.TrimSpace(actor)
	if tx == nil || actor == "" {
		return nil
	}
	if setter, ok := tx.(actorSetter); ok {
		return setter.setActor(actor)
	}
	return nil
}

func (u *unitOfWork) setActor(actor string) error {
	if u == nil || u.db == nil {
		return nil
	}
	if u.db.Dialector != nil && u.db.Dialector.Name() == "postgres" {
		return u.db.Exec("SELECT set_config('app.current_user', ?, true)", actor).Error
	}
	return nil
}

func (u *unitOfWork) Users() UserRepository {
	return NewUserRepository(u.db)
}

func (u *unitOfWork) Apps() ApplicationRepository {
	return NewApplicationRepository(u.db)
}

func (u *unitOfWork) Roles() RoleRepository {
	return NewRoleRepository(u.db)
}

func (u *unitOfWork) UAR() UserApplicationRoleRepository {
	return NewUserApplicationRoleRepository(u.db)
}

func (u *unitOfWork) PasswordResets() PasswordResetRepository {
	return NewPasswordResetRepository(u.db)
}

func (u *unitOfWork) Rules() ApplicationRuleRepository {
	return NewApplicationRuleRepository(u.db)
}

func (u *unitOfWork) EmailVerifications() EmailVerificationRepository {
	return NewEmailVerificationRepository(u.db)
}

func (u *unitOfWork) RefreshTokens() RefreshTokenRepository {
	return NewRefreshTokenRepository(u.db)
}

func (u *unitOfWork) Mfa() MfaRepository {
	return NewMfaRepository(u.db)
}

func (u *unitOfWork) Identities() UserIdentityRepository {
	return NewUserIdentityRepository(u.db)
}

type transactionManager struct {
	db *gorm.DB
}

func (tx *transactionManager) WithinTransaction(fn func(tx TxRepository) error) error {
	return tx.db.Transaction(func(tx *gorm.DB) error {
		return fn(&unitOfWork{db: tx})
	})
}
