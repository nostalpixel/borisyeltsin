package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

type ledger struct {
	Services []map[string]any `json:"services"`
	Grants   []map[string]any `json:"grants"`
	Org      struct {
		LedgerOpen bool `json:"ledger_open"`
	} `json:"organization"`
}

func readLedger(t *testing.T, h http.Handler, a *actor) ledger {
	t.Helper()
	rec := call(h, http.MethodGet, "/api/v1/workspace", nil, a)
	if rec.Code != http.StatusOK {
		t.Fatalf("workspace %d %s", rec.Code, rec.Body)
	}
	var out ledger
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

func (l ledger) has(id string) (map[string]any, bool) {
	for _, svc := range l.Services {
		if svc["id"] == id {
			return svc, true
		}
	}
	return nil, false
}

// Grants from the UI: a member sees a granted service read-only, a manager
// edits it, a read-only user never edits, revoking hides it again, and the
// organization-wide switch shows everything to everyone.
func TestServiceAccessGrantsAndOpenLedger(t *testing.T) {
	srv, q := newServer(t)
	h := srv.Handler()
	org, err := q.CreateOrganization(context.Background(), "Access")
	if err != nil {
		t.Fatal(err)
	}
	admin := srv.addUser(t, q, org.ID, "admin", "active")
	manager := srv.addUser(t, q, org.ID, "manager", "active")
	member := srv.addUser(t, q, org.ID, "member", "active")
	reader := srv.addUser(t, q, org.ID, "readonly", "active")
	create := func(name, category string) string {
		rec := call(h, http.MethodPost, "/api/v1/services", map[string]any{"name": name, "category": category}, &admin)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %d %s", rec.Code, rec.Body)
		}
		return decodeJSON(t, rec.Body.Bytes())["id"].(string)
	}
	x := create("X", "infra")
	y := create("Y", "comms")
	z := create("Z", "comms")
	for _, a := range []*actor{&manager, &member, &reader} {
		if l := readLedger(t, h, a); len(l.Services) != 0 {
			t.Fatalf("%s sees %d services before any grant", a.user.Role, len(l.Services))
		}
	}

	// Grant X to the member, the manager and the read-only user.
	for _, a := range []*actor{&member, &manager, &reader} {
		if rec := call(h, http.MethodPost, "/api/v1/services/"+x+"/grants", map[string]any{"user_id": a.user.ID}, &admin); rec.Code != http.StatusOK {
			t.Fatalf("grant %d %s", rec.Code, rec.Body)
		}
	}
	// A manager cannot grant a service they only view through someone else's grant? They can edit X now, so they may share it.
	if rec := call(h, http.MethodPost, "/api/v1/services/"+y+"/grants", map[string]any{"user_id": member.user.ID}, &manager); rec.Code != http.StatusNotFound {
		t.Fatalf("manager granting an invisible service %d %s", rec.Code, rec.Body)
	}
	l := readLedger(t, h, &member)
	svc, ok := l.has(x)
	if !ok || svc["can_edit"] != false || len(l.Services) != 1 {
		t.Fatalf("member ledger after grant: %+v", l.Services)
	}
	if len(l.Grants) != 3 {
		t.Fatalf("member sees %d grants on X, want 3", len(l.Grants))
	}
	if rec := call(h, http.MethodPatch, "/api/v1/services/"+x, map[string]any{"name": "X2"}, &member); rec.Code != http.StatusNotFound {
		t.Fatalf("member edit %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodPatch, "/api/v1/services/"+x, map[string]any{"name": "X2"}, &reader); rec.Code != http.StatusNotFound {
		t.Fatalf("readonly edit with grant %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodPatch, "/api/v1/services/"+x, map[string]any{"name": "X2"}, &manager); rec.Code != http.StatusOK {
		t.Fatalf("manager edit with grant %d %s", rec.Code, rec.Body)
	}
	if svc, _ := readLedger(t, h, &manager).has(x); svc["can_edit"] != true {
		t.Fatalf("manager can_edit on X: %v", svc)
	}
	// The manager can read the service's history; the member cannot.
	if rec := call(h, http.MethodGet, "/api/v1/services/"+x+"/audit", nil, &member); rec.Code != http.StatusNotFound {
		t.Fatalf("member history %d", rec.Code)
	}
	rec := call(h, http.MethodGet, "/api/v1/services/"+x+"/audit", nil, &manager)
	if rec.Code != http.StatusOK {
		t.Fatalf("history %d %s", rec.Code, rec.Body)
	}
	var history struct {
		Events []struct {
			Action   string          `json:"action"`
			Metadata json.RawMessage `json:"metadata"`
		} `json:"events"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &history)
	granted := 0
	for _, event := range history.Events {
		if event.Action == "service_granted" {
			granted++
		}
	}
	if granted != 3 {
		t.Fatalf("history has %d grants: %+v", granted, history.Events)
	}

	// Revoking hides X from the member again and is audited with the user.
	if rec := call(h, http.MethodDelete, "/api/v1/services/"+x+"/grants/"+member.user.ID.String(), map[string]any{}, &admin); rec.Code != http.StatusOK {
		t.Fatalf("revoke %d %s", rec.Code, rec.Body)
	}
	if l := readLedger(t, h, &member); len(l.Services) != 0 {
		t.Fatalf("member still sees %d services after revoke", len(l.Services))
	}
	var revoked int
	if err := srv.Pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action = 'service_grant_revoked' AND metadata->>'user_id' = $1", member.user.ID.String()).Scan(&revoked); err != nil || revoked != 1 {
		t.Fatalf("revoke audit %d %v", revoked, err)
	}

	// Bulk grant by category: admin only.
	if rec := call(h, http.MethodPost, "/api/v1/users/"+member.user.ID.String()+"/grants", map[string]any{"category": "comms"}, &manager); rec.Code != http.StatusForbidden {
		t.Fatalf("manager bulk grant %d %s", rec.Code, rec.Body)
	}
	rec = call(h, http.MethodPost, "/api/v1/users/"+member.user.ID.String()+"/grants", map[string]any{"category": "comms", "service_ids": []string{x}}, &admin)
	if rec.Code != http.StatusOK || decodeJSON(t, rec.Body.Bytes())["granted"].(float64) != 3 {
		t.Fatalf("bulk grant %d %s", rec.Code, rec.Body)
	}
	if l := readLedger(t, h, &member); len(l.Services) != 3 {
		t.Fatalf("member sees %d services after bulk grant, want X, Y, Z", len(l.Services))
	}
	if rec := call(h, http.MethodPost, "/api/v1/users/"+uuid.NewString()+"/grants", map[string]any{"category": "comms"}, &admin); rec.Code != http.StatusNotFound {
		t.Fatalf("bulk grant to a stranger %d", rec.Code)
	}

	// Open ledger: everyone reads everything, nobody gains edit rights.
	if rec := call(h, http.MethodPost, "/api/v1/organization/ledger-open", map[string]any{"open": true}, &manager); rec.Code != http.StatusForbidden {
		t.Fatalf("manager opening the ledger %d", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/v1/organization/ledger-open", map[string]any{"open": true}, &admin); rec.Code != http.StatusOK {
		t.Fatalf("open ledger %d %s", rec.Code, rec.Body)
	}
	l = readLedger(t, h, &reader)
	if !l.Org.LedgerOpen || len(l.Services) != 3 {
		t.Fatalf("readonly with open ledger: open=%v services=%d", l.Org.LedgerOpen, len(l.Services))
	}
	if svc, _ := readLedger(t, h, &manager).has(z); svc["can_edit"] != false {
		t.Fatalf("open ledger gave the manager edit on Z: %v", svc)
	}
	if rec := call(h, http.MethodPatch, "/api/v1/services/"+z, map[string]any{"name": "Z2"}, &manager); rec.Code != http.StatusNotFound {
		t.Fatalf("manager edit through open ledger %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/v1/exports/services.csv", nil, &reader); rec.Code != http.StatusOK || !containsAll(rec.Body.String(), "X2", "Y", "Z") {
		t.Fatalf("export under open ledger %d %q", rec.Code, rec.Body.String())
	}
	_ = y
}

func containsAll(body string, parts ...string) bool { // strings.Contains for several needles
	for _, part := range parts {
		found := false
		for i := 0; i+len(part) <= len(body); i++ {
			if body[i:i+len(part)] == part {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
