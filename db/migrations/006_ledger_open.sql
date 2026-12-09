-- Organization-wide ledger visibility. When ledger_open is true every active
-- member (manager, member, readonly) can view every non-archived service;
-- editing still needs admin, or a manager who owns or was granted the
-- service. Off by default, which keeps the per-service grants of 0.4.0.
ALTER TABLE organizations ADD COLUMN ledger_open boolean NOT NULL DEFAULT false;
