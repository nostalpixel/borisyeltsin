import { useEffect, useMemo, useRef, useState } from "react";
import { api, explain } from "./api";
import { dueCounts, dueLabel, dueLevel, dueRows } from "./due";
import type { AccountRecord, CustomField, FileRef } from "./crypto/vault";
import { ACCEPT_ATTRIBUTE, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, checkFields, extensionOf, formatSize } from "./files";
import { categories, currencies, cycles, type Account, type AuditEvent, type Grant, type Service, type SessionUser, type Subscription, type TeamUser, type WorkspaceData } from "./types";

type Props = {
  data: WorkspaceData;
  user: SessionUser;
  category: string;
  readOnly: boolean;
  records: Record<string, AccountRecord>;
  unlocked: boolean;
  canStore: boolean;
  onReload: () => Promise<void>;
  onSaveRecord: (account: Account, change: Partial<AccountRecord>) => Promise<unknown>;
  onAttach: (account: Account, file: File) => Promise<void>;
  onRemoveDocument: (account: Account, ref: FileRef) => Promise<void>;
  onOpenDocument: (ref: FileRef) => Promise<void>;
  onImport: (file: File) => Promise<void>;
};

const noRecord: AccountRecord = { password: "", fields: [], files: [] };

export function Workspace({
  data,
  user,
  category,
  readOnly,
  records,
  unlocked,
  canStore,
  onReload,
  onSaveRecord,
  onAttach,
  onRemoveDocument,
  onOpenDocument,
  onImport,
}: Props) {
  const recordOf = (account: Account): AccountRecord | undefined => (account.vault_item_id ? records[account.vault_item_id] : unlocked ? noRecord : undefined);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [order, setOrder] = useState<SortOrder>(savedOrder);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [editing, setEditing] = useState<Service | null | "new">(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  // Teammates, for the owner picker and the Access panel. Loaded once.
  const [users, setUsers] = useState<TeamUser[]>([]);
  useEffect(() => {
    api<{ users: TeamUser[] }>("/api/v1/users").then(
      (out) => setUsers(out.users),
      () => setUsers([]),
    );
  }, []);
  const canCreate = user.role === "admin" || user.role === "manager";

  const byService = useMemo(() => {
    const accounts = new Map<string, Account[]>();
    for (const account of data.accounts) {
      const list = accounts.get(account.service_id) ?? [];
      list.push(account);
      accounts.set(account.service_id, list);
    }
    const subs = new Map<string, Subscription>();
    for (const sub of data.subscriptions) {
      if (sub.account_id && !subs.has(sub.account_id)) subs.set(sub.account_id, sub);
    }
    return { accounts, subs };
  }, [data]);

  const found = data.services.filter((service) => {
    if (category !== "all" && service.category !== category) return false;
    const accounts = byService.accounts.get(service.id) ?? [];
    const unclear = service.unclear || !service.url;
    if (filter === "unclear" && !unclear) return false;
    if (filter === "due" && !accounts.some((account) => dueOf(byService.subs.get(account.id)).level)) return false;
    const hay = [
      service.name,
      service.url,
      service.description,
      ...accounts.flatMap((account) => [
        account.label,
        account.login_hint,
        account.notes,
        account.card_label,
        // Decrypted extra fields and document names are searchable while the vault is open.
        ...(recordOf(account)?.fields.flatMap((field) => [field.name, field.value]) ?? []),
        ...(recordOf(account)?.files.map((file) => file.name) ?? []),
      ]),
    ]
      .join(" ")
      .toLocaleLowerCase();
    return hay.includes(query.toLocaleLowerCase());
  });
  const shown = sortServices(found, order);

  async function run(action: () => Promise<void>) {
    setError("");
    try {
      await action();
      await onReload();
    } catch (err) {
      setError(explain(err));
    }
  }

  return (
    <>
      <header className="topbar">
        <div className="crumb">
          workspace<span className="sep">/</span>
          <b>services</b>
        </div>
        <div className="top-actions">
          <a className="btn" href="/api/v1/exports/services.csv">
            ↓ CSV
          </a>
          <a className="btn" href="/api/v1/exports/services.xlsx">
            ↓ Excel
          </a>
          <label className="btn">
            Import backup
            <input
              className="sr-only"
              type="file"
              accept="application/json,.json"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (!file) return;
                setError("");
                onImport(file).then(
                  () => setNotice("Backup imported. No password was written to the database in plaintext."),
                  (err) => setError(explain(err)),
                );
              }}
            />
          </label>
        </div>
      </header>
      <div className="content">
        <div className="heading">
          <div>
            <h1>{categories.find((item) => item[0] === category)?.[1]}</h1>
            <p className="stat-strip">{statLine(data)}</p>
          </div>
          {canCreate && (
            <button className="btn primary" onClick={() => setEditing("new")}>
              ＋ Add service
            </button>
          )}
        </div>
        <DueBox
          category={category}
          rows={dueRows(
            category === "all" ? data.services : data.services.filter((service) => service.category === category),
            data.accounts,
            data.subscriptions,
          )}
          onOpen={(id) => {
            setOpen({ ...open, [id]: true });
            document.getElementById(`service-${id}`)?.scrollIntoView({ block: "nearest" });
          }}
        />
        {error && <div className="banner bad">{error}</div>}
        <p className="payment-legend" aria-label="Payment highlighting">
          <span className="warn">4–7 days until payment</span>
          <span className="alert">3 days or less, or overdue</span>
        </p>
        <div className="toolbar">
          <label className="search">
            <span>Search</span>
            <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="filter by service, host, login" />
          </label>
          <label className="sort-control">
            <span>Sort</span>
            <select
              value={order}
              onChange={(event) => {
                const next = event.target.value as SortOrder;
                setOrder(next);
                try {
                  localStorage.setItem(sortKey, next);
                } catch {
                  // Private windows may refuse storage; the choice lasts this visit.
                }
              }}
            >
              {sortOrders.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <div className="filters">
            {[
              ["all", "All"],
              ["unclear", "Needs review"],
              ["due", "Due in the next 7 days"],
            ].map(([id, label]) => (
              <button key={id} className={filter === id ? "filter active" : "filter"} onClick={() => setFilter(id)}>
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="ledger">
        <div className="list-head" aria-hidden="true">
          <span>Service</span>
          <span className="num">Accounts</span>
          <span className="num">Cost / mo</span>
          <span>Due</span>
          <span />
        </div>
        <div id="services">
          {shown.length === 0 && <div className="empty-state">No services found. Try another search or filter.</div>}
          {shown.map((service) => {
            const accounts = byService.accounts.get(service.id) ?? [];
            const dueDays = nearestDue(accounts, byService.subs);
            const level = dueDays === null ? "" : dueDays <= 3 ? "danger" : "warning";
            const opened = open[service.id];
            // A member or a read-only user sees a granted service without editing it.
            const frozen = readOnly || !service.can_edit;
            return (
              <section key={service.id} id={`service-${service.id}`} className={`service ${opened ? "open" : ""} ${level ? `due-${level}` : ""}`}>
                <button className="service-toggle" aria-expanded={opened} onClick={() => setOpen({ ...open, [service.id]: !opened })}>
                  <span className="identity">
                    <span className="logo" style={{ ["--logo-bg" as string]: service.logo_bg, ["--logo-fg" as string]: service.logo_fg }}>
                      {service.logo}
                    </span>
                    <span>
                      <span className="service-name">
                        {service.name}
                        {(service.unclear || !service.url) && <span className="tag">Review</span>}
                      </span>
                      <span className="service-sub">{hostOf(service.url) || service.description}</span>
                    </span>
                  </span>
                  <span className="account-count num">{accounts.length}</span>
                  <span className={`monthly num ${money(accounts, byService.subs) ? "" : "empty"}`}>
                    {money(accounts, byService.subs) || "—"}
                  </span>
                  <span className={`due-cell ${level ? "" : "none"}`}>
                    {level ? (
                      <>
                        <span className="glyph" aria-hidden="true">
                          {level === "danger" ? "▲" : "●"}
                        </span>
                        {dueLabel(dueDays ?? 0)}
                      </>
                    ) : (
                      "—"
                    )}
                  </span>
                  <span className="chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
                {opened && (
                  <div className="service-body">
                    <div className="service-tools">
                      <div>
                        {service.url ? (
                          <a className="btn" href={service.url} target="_blank" rel="noopener noreferrer">
                            Open site ↗
                          </a>
                        ) : (
                          <span className="modal-hint">Name and site need review</span>
                        )}
                      </div>
                      {!frozen && (
                        <div className="service-tools-right">
                          <button className="btn subtle" onClick={() => setEditing(service)}>
                            Edit service
                          </button>
                          <button className="btn subtle danger" onClick={() => run(() => api(`/api/v1/services/${service.id}/archive`, "POST", {}))}>
                            Archive
                          </button>
                        </div>
                      )}
                    </div>
                    <AccessPanel
                      service={service}
                      viewer={user}
                      users={users}
                      grants={data.grants.filter((grant) => grant.service_id === service.id)}
                      onGrant={(userID) => run(() => api(`/api/v1/services/${service.id}/grants`, "POST", { user_id: userID }))}
                      onRevoke={(userID) => run(() => api(`/api/v1/services/${service.id}/grants/${userID}`, "DELETE", {}))}
                      onOwner={(userID) => run(() => api(`/api/v1/services/${service.id}`, "PATCH", { owner_id: userID }))}
                    />
                    <div className="accounts">
                      {accounts.map((account, index) => (
                        <AccountEditor
                          key={account.id}
                          index={index}
                          account={account}
                          sub={byService.subs.get(account.id)}
                          record={recordOf(account)}
                          readOnly={frozen}
                          canStore={canStore}
                          onSave={async (body, change) => {
                            await api(`/api/v1/accounts/${account.id}`, "PATCH", body);
                            const before = recordOf(account) ?? noRecord;
                            const changed =
                              (change.password !== undefined && change.password !== before.password) ||
                              (change.fields !== undefined && JSON.stringify(change.fields) !== JSON.stringify(before.fields));
                            if (changed) {
                              await onSaveRecord(account, change);
                            }
                            await onReload();
                            setNotice("Account saved.");
                          }}
                          onAttach={async (file) => {
                            await onAttach(account, file);
                            await onReload();
                            setNotice(`${file.name} encrypted and attached.`);
                          }}
                          onRemoveDocument={async (ref) => {
                            await onRemoveDocument(account, ref);
                            await onReload();
                            setNotice(`${ref.name} removed.`);
                          }}
                          onOpenDocument={onOpenDocument}
                          onDelete={() => run(() => api(`/api/v1/accounts/${account.id}`, "DELETE", {}))}
                          onMarkPaid={async () => {
                            const sub = byService.subs.get(account.id);
                            if (!sub) return;
                            const next = (await api(`/api/v1/subscriptions/${sub.id}/paid`, "POST", {})) as Subscription;
                            await onReload();
                            setNotice(`${service.name} marked paid. Next payment ${next.renewal_date}.`);
                          }}
                        />
                      ))}
                    </div>
                    {!frozen && (
                      <button className="add-account" onClick={() => run(() => api(`/api/v1/services/${service.id}/accounts`, "POST", { label: `Account ${accounts.length + 1}` }))}>
                        ＋ Add account
                      </button>
                    )}
                  </div>
                )}
              </section>
            );
          })}
        </div>
        </div>
        <footer className="bottom">
          <span>
            Showing {found.length} of {data.services.length} services
          </span>
          <StatusLine text={notice || "exports never contain passwords"} />
        </footer>
      </div>
      {editing && (
        <ServiceDialog
          service={editing === "new" ? null : editing}
          category={category}
          owners={user.role === "admin" ? users.filter((member) => member.status === "active") : []}
          onClose={() => setEditing(null)}
          onSave={async (body) => {
            if (editing === "new") await api("/api/v1/services", "POST", body);
            else await api(`/api/v1/services/${editing.id}`, "PATCH", body);
            setEditing(null);
            await onReload();
          }}
        />
      )}
    </>
  );
}

// DueBox sits above the ledger. On All services it only counts, so the page
// stays readable; inside a category it names each payment in three columns.
// A row goes away when someone presses "Mark paid" on that account.
function DueBox({ category, rows, onOpen }: { category: string; rows: ReturnType<typeof dueRows>; onOpen: (serviceID: string) => void }) {
  if (rows.length === 0) return null;
  const counts = dueCounts(rows);
  const plural = (n: number) => (n === 1 ? "1 service" : `${n} services`);
  if (category === "all") {
    return (
      <div className="due-box" role="status">
        {counts.warning > 0 && (
          <span className="due-count due-warning">
            <span className="glyph" aria-hidden="true">
              ●
            </span>
            4–7 days: {plural(counts.warning)}
          </span>
        )}
        {counts.danger > 0 && (
          <span className="due-count due-danger">
            <span className="glyph" aria-hidden="true">
              ▲
            </span>
            3 days or less: {plural(counts.danger)}
          </span>
        )}
        <span className="due-hint">Open a category to see which. Press Mark paid on the account to clear a flag.</span>
      </div>
    );
  }
  return (
    <div className="due-box due-list" role="status">
      {rows.map((row, index) => {
        const level = dueLevel(row.days);
        return (
          <div key={`${row.service_id}-${row.account}-${index}`} className={`due-row due-${level}`}>
            <button type="button" className="due-service" onClick={() => onOpen(row.service_id)}>
              <span className="glyph" aria-hidden="true">
                {level === "danger" ? "▲" : "●"}
              </span>
              {row.service}
              {row.account && <small>{row.account}</small>}
            </button>
            <span className="due-when">
              {dueLabel(row.days)}
              <small>{row.renewal_date}</small>
            </span>
            <span className="due-cost num">
              {row.cost} {row.currency}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function CategoryNav(props: {
  category: string;
  services: Service[];
  accounts: Account[];
  subscriptions: Subscription[];
  onPick: (id: string) => void;
}) {
  const accounts = new Map<string, Account[]>();
  for (const account of props.accounts) {
    const list = accounts.get(account.service_id) ?? [];
    list.push(account);
    accounts.set(account.service_id, list);
  }
  const subs = new Map<string, Subscription>();
  for (const sub of props.subscriptions) {
    if (sub.account_id) subs.set(sub.account_id, sub);
  }
  return (
    <nav className="nav" aria-label="Categories">
      {categories.map(([id, label, symbol]) => {
        const rows = id === "all" ? props.services : props.services.filter((service) => service.category === id);
        const due = nearestDue(rows.flatMap((service) => accounts.get(service.id) ?? []), subs);
        const level = due === null ? "" : due <= 3 ? "danger" : "warning";
        return (
          <button key={id} className={`${props.category === id ? "active" : ""} ${level ? `due-${level}` : ""}`} onClick={() => props.onPick(id)}>
            <span className="nav-symbol">{symbol}</span>
            {label}
            <span className="count">{rows.length}</span>
          </button>
        );
      })}
    </nav>
  );
}

// statLine is the one-line summary under the title. Numbers, not tiles.
type SortOrder = "az" | "za" | "newest" | "oldest";

const sortOrders: [SortOrder, string][] = [
  ["az", "Name A–Z"],
  ["za", "Name Z–A"],
  ["newest", "Newest first"],
  ["oldest", "Oldest first"],
];

const sortKey = "be.services.sort";

function savedOrder(): SortOrder {
  try {
    const value = localStorage.getItem(sortKey);
    if (sortOrders.some(([id]) => id === value)) return value as SortOrder;
  } catch {
    // Storage can be blocked; fall back to the default.
  }
  return "az";
}

// Names compare the way people read them: case and accents ignored, numbers
// by value, so "Server 2" comes before "Server 10".
const byName = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

export function sortServices(services: Service[], order: SortOrder): Service[] {
  const sorted = [...services];
  if (order === "az" || order === "za") {
    const direction = order === "za" ? -1 : 1;
    sorted.sort((a, b) => direction * byName.compare(a.name, b.name) || a.id.localeCompare(b.id));
  } else {
    const direction = order === "newest" ? -1 : 1;
    sorted.sort((a, b) => direction * (Date.parse(a.created_at) - Date.parse(b.created_at)) || byName.compare(a.name, b.name));
  }
  return sorted;
}

function statLine(data: WorkspaceData): string {
  const parts = [`${data.summary.services} services`, `${data.summary.accounts} accounts`];
  for (const [currency, amount] of Object.entries(data.summary.monthly)) {
    parts.push(`${amount} ${currency}/mo`);
  }
  if (data.summary.due_soon + data.summary.overdue > 0) parts.push(`${data.summary.due_soon + data.summary.overdue} due soon`);
  if (data.summary.unclear > 0) parts.push(`${data.summary.unclear} need review`);
  return parts.join("  ·  ");
}

// StatusLine is the terminal-style footer. Its cursor blinks briefly after a change.
export function StatusLine({ text }: { text: string }) {
  const [fresh, setFresh] = useState(false);
  useEffect(() => {
    setFresh(true);
    const timer = window.setTimeout(() => setFresh(false), 2000);
    return () => window.clearTimeout(timer);
  }, [text]);
  return (
    <p className={`status-line ${fresh ? "fresh" : ""}`} role="status" aria-live="polite">
      &gt; {text}
      <span className="cursor" aria-hidden="true" />
    </p>
  );
}

function dueOf(sub: Subscription | undefined): { level: string; days: number | null } {
  if (!sub || (sub.due_level !== "warning" && sub.due_level !== "danger")) return { level: "", days: null };
  return { level: sub.due_level, days: sub.days };
}

function nearestDue(accounts: Account[], subs: Map<string, Subscription>): number | null {
  let best: number | null = null;
  for (const account of accounts) {
    const due = dueOf(subs.get(account.id));
    if (due.days === null) continue;
    if (best === null || due.days < best) best = due.days;
  }
  return best;
}

function money(accounts: Account[], subs: Map<string, Subscription>): string {
  const sums: Record<string, number> = {};
  for (const account of accounts) {
    const sub = subs.get(account.id);
    if (!sub) continue;
    const amount = Number(sub.monthly);
    if (!Number.isFinite(amount)) continue;
    sums[sub.currency] = (sums[sub.currency] ?? 0) + amount;
  }
  return Object.entries(sums)
    .map(([currency, amount]) => `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(amount)} ${currency}`)
    .join("\n");
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function AccountEditor({
  account,
  sub,
  index,
  record,
  readOnly,
  canStore,
  onSave,
  onDelete,
  onAttach,
  onRemoveDocument,
  onOpenDocument,
  onMarkPaid,
}: {
  account: Account;
  sub?: Subscription;
  index: number;
  // The decrypted vault entry; undefined while the vault is locked.
  record?: AccountRecord;
  readOnly: boolean;
  canStore: boolean;
  onSave: (body: Record<string, unknown>, change: Partial<AccountRecord>) => Promise<void>;
  onDelete: () => void;
  onAttach: (file: File) => Promise<void>;
  onRemoveDocument: (ref: FileRef) => Promise<void>;
  onOpenDocument: (ref: FileRef) => Promise<void>;
  onMarkPaid: () => Promise<void>;
}) {
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");
  const [fields, setFields] = useState<CustomField[]>(record?.fields ?? []);
  const [busy, setBusy] = useState("");
  const password = record?.password ?? "";
  const writable = !readOnly && canStore && record !== undefined;
  const due = dueOf(sub);

  function setField(at: number, change: Partial<CustomField>) {
    setFields(fields.map((field, i) => (i === at ? { ...field, ...change } : field)));
  }

  async function documentAction(label: string, action: () => Promise<void>) {
    setError("");
    setBusy(label);
    try {
      await action();
    } catch (err) {
      setError(explain(err));
    } finally {
      setBusy("");
    }
  }
  return (
    <article className={`account ${due.level ? `due-${due.level}` : ""}`}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const cycle = String(form.get("billing_cycle") ?? "monthly");
          const custom = Number(form.get("custom_interval_days") ?? 0);
          setError("");
          const change: Partial<AccountRecord> = {};
          if (writable) {
            try {
              change.fields = checkFields(fields);
            } catch (err) {
              setError(explain(err));
              return;
            }
            change.password = String(form.get("password") ?? "");
          } else if (canStore) {
            change.password = String(form.get("password") ?? "");
          }
          onSave(
            {
              label: String(form.get("label") ?? ""),
              login_hint: String(form.get("login_hint") ?? ""),
              card_label: String(form.get("card_label") ?? ""),
              notes: String(form.get("notes") ?? ""),
              billing_cycle: cycle,
              renewal_date: String(form.get("renewal_date") ?? ""),
              cost: String(form.get("cost") ?? ""),
              currency: String(form.get("currency") ?? "USD"),
              custom_interval_days: cycle === "custom" ? custom : undefined,
            },
            change,
          ).then(
            () => {
              if (change.fields) setFields(change.fields);
            },
            (err) => setError(explain(err)),
          );
        }}
      >
        <div className="account-top">
          <div className="account-title">
            <span className="account-number">{String(index + 1).padStart(2, "0")}</span>
            <input className="account-label" name="label" aria-label={`Account name ${index + 1}`} defaultValue={account.label} maxLength={80} disabled={readOnly} />
          </div>
          {!readOnly && (
            <button type="button" className="btn subtle danger" onClick={onDelete}>
              Delete
            </button>
          )}
        </div>
        <div className="fields">
          <label className="field">
            <span>Login / email</span>
            <input name="login_hint" defaultValue={account.login_hint} placeholder="Enter a login or email" disabled={readOnly} autoComplete="off" />
          </label>
          <label className="field">
            <span>Password / access link</span>
            <span className="password">
              <input name="password" type={show ? "text" : "password"} defaultValue={password} placeholder={canStore ? "Enter a password" : "Unlock the vault first"} disabled={readOnly || !canStore} autoComplete="new-password" />
              <button type="button" onClick={() => setShow(!show)}>
                {show ? "Hide" : "Show"}
              </button>
            </span>
          </label>
          <label className="field">
            <span>Payment method / card</span>
            <input name="card_label" defaultValue={account.card_label} placeholder="Card name, last 4 digits" disabled={readOnly} />
          </label>
          <label className="field">
            <span>Cost</span>
            <span className="cost">
              <input name="cost" defaultValue={sub?.cost ?? ""} inputMode="decimal" placeholder="0.00" disabled={readOnly} />
              <select name="currency" defaultValue={sub?.currency ?? "USD"} aria-label="Currency" disabled={readOnly}>
                {currencies.map((currency) => (
                  <option key={currency}>{currency}</option>
                ))}
              </select>
            </span>
          </label>
          <label className="field">
            <span>Billing cycle</span>
            <select name="billing_cycle" defaultValue={sub?.billing_cycle ?? "monthly"} disabled={readOnly}>
              {cycles.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Next payment date</span>
            <input name="renewal_date" type="date" defaultValue={sub?.renewal_date ?? ""} disabled={readOnly} />
            {(due.level || (sub && !readOnly)) && (
              <span className="date-row">
                {due.level && <small className={`date-hint due-${due.level}`}>{dueLabel(due.days ?? 0)}</small>}
                {sub && !readOnly && (
                  <button
                    type="button"
                    className={`text-button mark-paid ${busy ? "disabled" : ""}`}
                    disabled={Boolean(busy)}
                    title="Record today's payment and move the date one billing cycle forward"
                    onClick={() => documentAction("paid", onMarkPaid)}
                  >
                    {busy === "paid" ? "Saving…" : "Mark paid"}
                  </button>
                )}
              </span>
            )}
          </label>
          <label className="field">
            <span>Custom interval, days</span>
            <input name="custom_interval_days" type="number" min={1} defaultValue={sub?.custom_interval_days ?? ""} disabled={readOnly} />
          </label>
          <label className="field notes">
            <span>Notes</span>
            <input name="notes" defaultValue={account.notes} placeholder="Plan, owner, comment" disabled={readOnly} />
          </label>
        </div>
        <section className="extras" aria-label={`Extra fields for account ${index + 1}`}>
          <div className="extras-head">
            <h4>Extra fields</h4>
            {writable && fields.length < MAX_FIELDS && (
              <button type="button" className="btn subtle" onClick={() => setFields([...fields, { name: "", value: "" }])}>
                ＋ Add field
              </button>
            )}
          </div>
          {record === undefined ? (
            <p className="modal-hint">Unlock the vault to see extra fields and documents. They are encrypted together with the password.</p>
          ) : fields.length === 0 ? (
            <p className="modal-hint">None yet. Use them for an account ID, a support PIN or a contract number. Saved with the account, encrypted.</p>
          ) : (
            fields.map((field, at) => (
              <div className="extra-row" key={at}>
                <label className="field">
                  <span>Name</span>
                  <input value={field.name} onChange={(event) => setField(at, { name: event.target.value })} placeholder="e.g. Account ID" maxLength={MAX_FIELD_NAME} disabled={!writable} />
                </label>
                <label className="field">
                  <span>Value</span>
                  <textarea value={field.value} onChange={(event) => setField(at, { value: event.target.value })} rows={2} maxLength={MAX_FIELD_VALUE} disabled={!writable} />
                </label>
                {writable && (
                  <button
                    type="button"
                    className="btn subtle danger"
                    aria-label={`Remove field ${field.name || at + 1}`}
                    onClick={() => setFields(fields.filter((_, i) => i !== at))}
                  >
                    Remove
                  </button>
                )}
              </div>
            ))
          )}
        </section>
        {record !== undefined && (
          <section className="extras" aria-label={`Documents for account ${index + 1}`}>
            <div className="extras-head">
              <h4>Documents</h4>
              {writable && (
                <label className={`btn subtle ${busy ? "disabled" : ""}`}>
                  {busy === "upload" ? "Encrypting…" : "＋ Attach document"}
                  <input
                    className="sr-only"
                    type="file"
                    accept={ACCEPT_ATTRIBUTE}
                    disabled={Boolean(busy)}
                    onChange={(event) => {
                      const file = event.target.files?.[0];
                      event.target.value = "";
                      if (file) documentAction("upload", () => onAttach(file));
                    }}
                  />
                </label>
              )}
            </div>
            {record.files.length === 0 ? (
              <p className="modal-hint">Contracts, invoices, keys. PDF, OpenDocument, images or plain text up to 10 MB; no Word, Excel or Apple formats.</p>
            ) : (
              <ul className="documents">
                {record.files.map((ref) => (
                  <li key={ref.id}>
                    <button type="button" className="text-button doc-name" disabled={Boolean(busy)} onClick={() => documentAction(ref.id, () => onOpenDocument(ref))}>
                      {ref.name}
                    </button>
                    <span className="service-sub">
                      {extensionOf(ref.name).toUpperCase()} · {formatSize(ref.size)} · {ref.added.slice(0, 10)}
                      {busy === ref.id && " · decrypting…"}
                    </span>
                    {writable && (
                      <button
                        type="button"
                        className="btn subtle danger"
                        disabled={Boolean(busy)}
                        onClick={() => {
                          if (window.confirm(`Remove "${ref.name}"? It is deleted for everyone who shares this vault.`)) {
                            documentAction(ref.id, () => onRemoveDocument(ref));
                          }
                        }}
                      >
                        Remove
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
        {!readOnly && (
          <div className="modal-actions">
            <button className="btn primary" type="submit">
              Save account
            </button>
          </div>
        )}
        {error && <p className="import-error">{error}</p>}
        {!canStore && <p className="modal-hint">Passwords, extra fields and documents are not sent until the vault is unlocked and recovery is set up.</p>}
      </form>
    </article>
  );
}

function personLabel(member: TeamUser | undefined, fallback = "someone who left"): string {
  if (!member) return fallback;
  return member.display_name ? `${member.display_name} (${member.email})` : member.email;
}

// AccessPanel says who owns a service and who else may see it. Editors add
// and remove grants here and can open the service's history. The grants
// endpoints and audit events existed since 0.1.0; this is their first UI.
function AccessPanel({
  service,
  viewer,
  users,
  grants,
  onGrant,
  onRevoke,
  onOwner,
}: {
  service: Service;
  viewer: SessionUser;
  users: TeamUser[];
  grants: Grant[];
  onGrant: (userID: string) => void;
  onRevoke: (userID: string) => void;
  onOwner: (userID: string) => void;
}) {
  const [pick, setPick] = useState("");
  const [history, setHistory] = useState<AuditEvent[] | null>(null);
  const [historyError, setHistoryError] = useState("");
  const byID = new Map(users.map((member) => [member.id, member]));
  const owner = service.owner_id ? byID.get(service.owner_id) : undefined;
  const granted = grants.map((grant) => grant.user_id);
  const candidates = users.filter((member) => member.status === "active" && member.role !== "admin" && member.id !== service.owner_id && !granted.includes(member.id));
  const editor = service.can_edit && viewer.role !== "readonly";

  async function loadHistory() {
    setHistoryError("");
    try {
      const out = await api<{ events: AuditEvent[] }>(`/api/v1/services/${service.id}/audit`);
      setHistory(out.events);
    } catch (err) {
      setHistoryError(explain(err));
    }
  }

  return (
    <section className="access" aria-label={`Access to ${service.name}`}>
      <div className="access-row">
        <span className="access-label">Owner</span>
        {viewer.role === "admin" && users.length > 0 ? (
          <select className="inline-select" aria-label="Owner" value={service.owner_id ?? ""} onChange={(event) => onOwner(event.target.value)}>
            {!service.owner_id && <option value="">Nobody</option>}
            {users
              .filter((member) => member.status === "active" || member.id === service.owner_id)
              .map((member) => (
                <option key={member.id} value={member.id}>
                  {personLabel(member)}
                </option>
              ))}
          </select>
        ) : (
          <span>{service.owner_id ? personLabel(owner) : "Nobody"}</span>
        )}
      </div>
      <div className="access-row">
        <span className="access-label">Shared with</span>
        <span className="access-people">
          {granted.length === 0 && <span className="modal-hint">Admins{service.owner_id ? " and the owner" : ""} only</span>}
          {granted.map((userID) => {
            const member = byID.get(userID);
            return (
              <span key={userID} className="chip">
                {personLabel(member)}
                {member && <small>{member.role === "manager" ? "can edit" : "reads"}</small>}
                {editor && (
                  <button type="button" aria-label={`Remove access for ${personLabel(member)}`} onClick={() => onRevoke(userID)}>
                    ×
                  </button>
                )}
              </span>
            );
          })}
          {editor && candidates.length > 0 && (
            <span className="access-add">
              <select className="inline-select" aria-label="Share with" value={pick} onChange={(event) => setPick(event.target.value)}>
                <option value="">Share with…</option>
                {candidates.map((member) => (
                  <option key={member.id} value={member.id}>
                    {personLabel(member)} · {member.role}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn subtle"
                disabled={!pick}
                onClick={() => {
                  onGrant(pick);
                  setPick("");
                }}
              >
                Grant
              </button>
            </span>
          )}
        </span>
      </div>
      {editor && (
        <div className="access-row">
          <span className="access-label">History</span>
          <span className="access-history">
            {history === null ? (
              <button type="button" className="text-button" onClick={loadHistory}>
                Show history
              </button>
            ) : history.length === 0 ? (
              <span className="modal-hint">No events recorded.</span>
            ) : (
              <ul>
                {history.map((event) => (
                  <li key={event.id}>
                    <span className="mono">{event.created_at.slice(0, 16).replace("T", " ")}</span> {event.action.replaceAll("_", " ")}
                    {event.metadata?.user_id && <> · {personLabel(byID.get(event.metadata.user_id), "a former member")}</>}
                    {event.actor_id && <small> by {personLabel(byID.get(event.actor_id), "a former member")}</small>}
                  </li>
                ))}
              </ul>
            )}
            {historyError && <span className="import-error">{historyError}</span>}
          </span>
        </div>
      )}
    </section>
  );
}

function ServiceDialog({
  service,
  category,
  owners,
  onClose,
  onSave,
}: {
  service: Service | null;
  category: string;
  // Active teammates an admin may name as owner; empty for everyone else.
  owners: TeamUser[];
  onClose: () => void;
  onSave: (body: Record<string, unknown>) => Promise<void>;
}) {
  const [error, setError] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
  }, []);
  return (
    <dialog ref={dialog} className="grid" onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          setError("");
          const owner = String(form.get("owner_id") ?? "");
          onSave({
            name: String(form.get("name") ?? ""),
            url: String(form.get("url") ?? ""),
            category: String(form.get("category") ?? "other"),
            description: String(form.get("description") ?? ""),
            unclear: form.get("unclear") === "on",
            ...(owner ? { owner_id: owner } : {}),
          }).catch((err) => setError(explain(err)));
        }}
      >
        <h2>{service ? "Service settings" : "New service"}</h2>
        <label className="field">
          <span>Name</span>
          <input name="name" required maxLength={160} defaultValue={service?.name ?? ""} placeholder="For example, ChatGPT" />
        </label>
        <label className="field">
          <span>Website</span>
          <input name="url" type="url" defaultValue={service?.url ?? ""} placeholder="https://example.com" />
        </label>
        <label className="field">
          <span>Category</span>
          <select name="category" defaultValue={service?.category ?? (category === "all" ? "tools" : category)}>
            {categories.slice(1).map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Service note</span>
          <input name="description" maxLength={200} defaultValue={service?.description ?? ""} />
        </label>
        {owners.length > 0 && (
          <label className="field">
            <span>Owner</span>
            <select name="owner_id" defaultValue={service?.owner_id ?? ""}>
              {!service && <option value="">Me</option>}
              {owners.map((member) => (
                <option key={member.id} value={member.id}>
                  {personLabel(member)}
                </option>
              ))}
            </select>
            <small className="modal-hint">The owner can edit the service if they are a manager. Members and read-only users only read it.</small>
          </label>
        )}
        <label className="flex items-center gap-2 text-sm">
          <input name="unclear" type="checkbox" defaultChecked={service?.unclear ?? false} /> Needs review
        </label>
        {error && <p className="import-error">{error}</p>}
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" type="submit">
            Save
          </button>
        </div>
      </form>
    </dialog>
  );
}
