import { describe, expect, it } from "vitest";
import { daysUntil, dueCounts, dueLabel, dueLevel, dueRows } from "./due";

describe("due paint", () => {
  it("matches the reference windows", () => {
    expect(daysUntil("2026-11-01", "2026-10-25")).toBe(7);
    expect(dueLevel(7)).toBe("warning");
    expect(dueLevel(4)).toBe("warning");
    expect(dueLevel(3)).toBe("danger");
    expect(dueLevel(0)).toBe("danger");
    expect(dueLevel(-2)).toBe("danger");
    expect(dueLevel(8)).toBe("");
    expect(dueLabel(-2)).toBe("Overdue by 2 d");
    expect(dueLabel(0)).toBe("Due today");
    expect(dueLabel(5)).toBe("Due in 5 d");
    expect(daysUntil("2026-02-31", "2026-02-01")).toBeNull();
  });
});

it("dueRows keeps flagged subscriptions, nearest first; dueCounts counts services once", () => {
  const services = [
    { id: "s1", name: "Figma" },
    { id: "s2", name: "Twilio" },
    { id: "s3", name: "Njalla" },
  ];
  const accounts = [
    { id: "a1", service_id: "s1", label: "Design" },
    { id: "a2", service_id: "s1", label: "Marketing" },
    { id: "a3", service_id: "s2", label: "Main" },
    { id: "a4", service_id: "s3", label: "Main" },
  ];
  const sub = (account_id: string, days: number, due_level: string) => ({ account_id, days, due_level, renewal_date: "2026-12-15", cost: "25.00", currency: "USD" });
  const rows = dueRows(services, accounts, [sub("a1", 6, "warning"), sub("a2", 2, "danger"), sub("a3", 5, "warning"), sub("a4", 30, ""), { ...sub("a3", 1, "danger"), account_id: null }]);
  expect(rows.map((row) => `${row.service}/${row.account}`)).toEqual(["Figma/Marketing", "Twilio/Main", "Figma/Design"]);
  expect(dueCounts(rows)).toEqual({ warning: 1, danger: 1 });
});
