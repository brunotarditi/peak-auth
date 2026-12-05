package repo

import (
	"testing"
)

type recordingActorTx struct {
	TxRepository
	recordedActor string
}

func (r *recordingActorTx) setActor(actor string) error {
	r.recordedActor = actor
	return nil
}

func TestSetTransactionActor(t *testing.T) {
	t.Run("Nil or blank actor is safe no-op", func(t *testing.T) {
		if err := SetTransactionActor(nil, "admin@peak.local"); err != nil {
			t.Fatalf("expected nil error for nil tx, got %v", err)
		}

		rec := &recordingActorTx{}
		if err := SetTransactionActor(rec, "   "); err != nil {
			t.Fatalf("expected nil error for blank actor, got %v", err)
		}
		if rec.recordedActor != "" {
			t.Fatalf("expected empty actor for whitespace input, got %q", rec.recordedActor)
		}
	})

	t.Run("Trims and forwards actor to actorSetter implementation", func(t *testing.T) {
		rec := &recordingActorTx{}
		if err := SetTransactionActor(rec, "  admin@peak.local  "); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rec.recordedActor != "admin@peak.local" {
			t.Fatalf("expected 'admin@peak.local', got %q", rec.recordedActor)
		}
	})

	t.Run("Integration with PostgreSQL sets app.current_user locally if DB available", func(t *testing.T) {
		txDB := getTestDB(t)
		uow := &unitOfWork{db: txDB}
		if err := SetTransactionActor(uow, "forensic-actor@peak.local"); err != nil {
			t.Fatalf("SetTransactionActor failed on postgres tx: %v", err)
		}

		var current string
		if err := txDB.Raw("SELECT current_setting('app.current_user', true)").Scan(&current).Error; err != nil {
			t.Fatalf("failed reading app.current_user: %v", err)
		}
		if current != "forensic-actor@peak.local" {
			t.Fatalf("expected app.current_user='forensic-actor@peak.local', got %q", current)
		}
	})
}
