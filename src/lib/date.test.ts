import { describe, expect, it, vi, afterEach } from "vitest";
import { formatRelativeTime } from "./date";

afterEach(() => {
  vi.useRealTimers();
});

describe("formatRelativeTime", () => {
  it("returns empty string for invalid date", () => {
    expect(formatRelativeTime(new Date("invalid"), "zh")).toBe("");
    expect(formatRelativeTime(new Date(Number.NaN), "en")).toBe("");
  });

  it("handles past and future timestamps within 60 seconds across locales", () => {
    const base = new Date("2026-12-29T12:00:00Z");
    vi.useFakeTimers();
    vi.setSystemTime(base);

    expect(formatRelativeTime(new Date(base.getTime() - 10_000), "zh")).toBe("刚刚");
    expect(formatRelativeTime(new Date(base.getTime() - 50_000), "zh")).toBe("刚刚");
    expect(formatRelativeTime(new Date(base.getTime() - 10_000), "zh-CN")).toBe("刚刚");
    expect(formatRelativeTime(new Date(base.getTime() - 10_000), "en")).toBe(
      "less than a minute ago"
    );
    expect(formatRelativeTime(new Date(base.getTime() - 50_000), "en")).toBe(
      "less than a minute ago"
    );

    expect(formatRelativeTime(new Date(base.getTime() + 10_000), "zh")).toBe("即将");
    expect(formatRelativeTime(new Date(base.getTime() + 50_000), "zh")).toBe("即将");
    expect(formatRelativeTime(new Date(base.getTime() + 10_000), "zh-CN")).toBe("即将");
    expect(formatRelativeTime(new Date(base.getTime() + 10_000), "en")).toBe(
      "in less than a minute"
    );
  });

  it("formats minutes, hours, days, months, and years", () => {
    const base = new Date("2026-12-29T12:00:00Z");
    vi.useFakeTimers();
    vi.setSystemTime(base);

    expect(formatRelativeTime(new Date(base.getTime() - 5 * 60_000), "en")).toContain("5 minutes");
    expect(formatRelativeTime(new Date(base.getTime() - 2 * 3_600_000), "zh-CN")).toContain("2");
    expect(formatRelativeTime(new Date(base.getTime() - 3 * 86_400_000), "en")).toContain("3 days");
    expect(formatRelativeTime(new Date(base.getTime() - 45 * 86_400_000), "en")).toContain("month");
    expect(formatRelativeTime(new Date(base.getTime() - 400 * 86_400_000), "en")).toContain("year");
  });
});
