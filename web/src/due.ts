export function daysUntil(date: string, today: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const time = Date.parse(`${date}T00:00:00Z`);
  if (!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== date) return null;
  return Math.round((time - Date.parse(`${today}T00:00:00Z`)) / 86400000);
}

export function dueLevel(days: number | null): "" | "warning" | "danger" {
  if (days === null || days > 7) return "";
  if (days <= 3) return "danger";
  return "warning";
}

export function dueLabel(days: number): string {
  if (days < 0) return `Overdue by ${Math.abs(days)} d`;
  if (days === 0) return "Due today";
  return `Due in ${days} d`;
}

export type DueRow = { service_id: string; service: string; account: string; days: number; renewal_date: string; cost: string; currency: string };

// dueRows lists every subscription flagged for payment, nearest first, so the
// box above the ledger can count them or lay them out.
export function dueRows(
  services: { id: string; name: string }[],
  accounts: { id: string; service_id: string; label: string }[],
  subscriptions: { account_id: string | null; due_level: string; days: number; renewal_date: string; cost: string; currency: string }[],
): DueRow[] {
  const serviceOf = new Map(services.map((service) => [service.id, service]));
  const accountOf = new Map(accounts.map((account) => [account.id, account]));
  const rows: DueRow[] = [];
  for (const sub of subscriptions) {
    if (sub.due_level !== "warning" && sub.due_level !== "danger") continue;
    const account = sub.account_id ? accountOf.get(sub.account_id) : undefined;
    const service = account ? serviceOf.get(account.service_id) : undefined;
    if (!account || !service) continue;
    rows.push({ service_id: service.id, service: service.name, account: account.label, days: sub.days, renewal_date: sub.renewal_date, cost: sub.cost, currency: sub.currency });
  }
  return rows.sort((a, b) => a.days - b.days || a.service.localeCompare(b.service));
}

// dueCounts says how many services, not subscriptions, sit in each band.
export function dueCounts(rows: DueRow[]): { warning: number; danger: number } {
  const nearest = new Map<string, number>();
  for (const row of rows) {
    const best = nearest.get(row.service_id);
    if (best === undefined || row.days < best) nearest.set(row.service_id, row.days);
  }
  let warning = 0;
  let danger = 0;
  for (const days of nearest.values()) {
    if (dueLevel(days) === "danger") danger++;
    else if (dueLevel(days) === "warning") warning++;
  }
  return { warning, danger };
}
