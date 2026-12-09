package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nostalpixel/borisyeltsin/internal/db"
)

// The "Paid" button records a payment, moves the renewal one cycle past
// today, and drops the stored alerts for the old date from the workspace.
func TestMarkPaidAdvancesRenewalAndClearsAlerts(t *testing.T) {
	f := newVaultFixture(t)
	_, accountID := f.fileAccount(t)
	today := time.Now().UTC()
	today = time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
	due := today.AddDate(0, 0, 3)
	rec := call(f.h, http.MethodPatch, "/api/v1/accounts/"+accountID, map[string]any{
		"label": "main", "billing_cycle": "monthly", "currency": "USD", "cost": "12.50", "renewal_date": due.Format("2006-01-02"),
	}, &f.owner)
	if rec.Code != http.StatusOK {
		t.Fatalf("save %d %s", rec.Code, rec.Body)
	}
	var subID uuid.UUID
	if err := f.srv.Pool.QueryRow(context.Background(), "SELECT id FROM subscriptions WHERE account_id = $1", accountID).Scan(&subID); err != nil {
		t.Fatal(err)
	}
	if err := f.q.InsertRenewalAlert(context.Background(), db.InsertRenewalAlertParams{OrganizationID: f.org.ID, SubscriptionID: subID, DaysBefore: 3, DueOn: due}); err != nil {
		t.Fatal(err)
	}
	alerts := func() int {
		ws := call(f.h, http.MethodGet, "/api/v1/workspace", nil, &f.owner)
		if ws.Code != http.StatusOK {
			t.Fatalf("workspace %d %s", ws.Code, ws.Body)
		}
		var out struct {
			Alerts []map[string]any `json:"alerts"`
		}
		_ = json.Unmarshal(ws.Body.Bytes(), &out)
		return len(out.Alerts)
	}
	if n := alerts(); n != 1 {
		t.Fatalf("alerts before payment: %d", n)
	}

	// A read-only member cannot mark anything paid; a service they cannot see reads as missing.
	viewer := f.srv.addUser(t, f.q, f.org.ID, "readonly", "active")
	if rec := call(f.h, http.MethodPost, "/api/v1/subscriptions/"+subID.String()+"/paid", nil, &viewer); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("viewer paid %d %s", rec.Code, rec.Body)
	}
	rec = call(f.h, http.MethodPost, "/api/v1/subscriptions/"+subID.String()+"/paid", map[string]any{"note": "card 4111 1111 1111 1111"}, &f.owner)
	if rec.Code != http.StatusBadRequest || errorCode(rec.Body.String()) != "card_number" {
		t.Fatalf("card number in note %d %s", rec.Code, rec.Body)
	}
	rec = call(f.h, http.MethodPost, "/api/v1/subscriptions/"+subID.String()+"/paid", nil, &f.owner)
	if rec.Code != http.StatusOK {
		t.Fatalf("paid %d %s", rec.Code, rec.Body)
	}
	var sub map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &sub)
	want := due.AddDate(0, 1, 0).Format("2006-01-02")
	if sub["renewal_date"] != want || sub["due_level"] != "" {
		t.Fatalf("after payment: %v, want renewal %s and no due level", sub, want)
	}
	var paid int
	var amount int64
	if err := f.srv.Pool.QueryRow(context.Background(), "SELECT count(*), coalesce(max(amount_minor), 0) FROM payments WHERE subscription_id = $1", subID).Scan(&paid, &amount); err != nil || paid != 1 || amount != 1250 {
		t.Fatalf("payments: %d of %d minor, %v", paid, amount, err)
	}
	if n := alerts(); n != 0 {
		t.Fatalf("alerts after payment: %d", n)
	}
	var audited int
	if err := f.srv.Pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action = 'payment_recorded' AND target_id = $1", subID.String()).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("audit rows: %d %v", audited, err)
	}
}
