const UNITS: Array<[Intl.RelativeTimeFormatUnit, number]> = [
  ["year", 365 * 24 * 60 * 60],
  ["month", 30 * 24 * 60 * 60],
  ["week", 7 * 24 * 60 * 60],
  ["day", 24 * 60 * 60],
  ["hour", 60 * 60],
  ["minute", 60],
  ["second", 1],
];

const formatterCache = new Map<string, Intl.RelativeTimeFormat>();

function isChineseLocale(lang: string): boolean {
  return lang.toLowerCase().startsWith("zh");
}

function getFormatter(lang: string): Intl.RelativeTimeFormat {
  const key = isChineseLocale(lang) ? "zh-CN" : "en-US";
  let fmt = formatterCache.get(key);
  if (!fmt) {
    fmt = new Intl.RelativeTimeFormat(key, { numeric: "auto" });
    formatterCache.set(key, fmt);
  }
  return fmt;
}

export function formatRelativeTime(date: Date, lang: string): string {
  const timestamp = date.getTime();
  if (!Number.isFinite(timestamp)) {
    return "";
  }
  const diffSeconds = Math.round((timestamp - Date.now()) / 1000);
  const absSeconds = Math.abs(diffSeconds);
  const zh = isChineseLocale(lang);
  const formatter = getFormatter(lang);

  if (absSeconds < 60) {
    if (diffSeconds > 0) {
      return zh ? "即将" : "in less than a minute";
    }
    return zh ? "刚刚" : "less than a minute ago";
  }

  for (const [unit, unitSeconds] of UNITS) {
    if (absSeconds >= unitSeconds || unit === "second") {
      const value = Math.round(diffSeconds / unitSeconds);
      return formatter.format(value, unit);
    }
  }
  return formatter.format(0, "second");
}
