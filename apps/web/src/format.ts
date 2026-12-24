export function formatSeoulDateTime(value: string | Date | null | undefined) {
  if (!value) return "-";
  const normalized = typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(value)
    ? `${value}Z`
    : value;
  const date = normalized instanceof Date ? normalized : new Date(normalized);
  if (Number.isNaN(date.getTime())) return "-";
  return new Intl.DateTimeFormat("sv-SE", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  }).format(date);
}

// Sources of the knowledge data.
const sourceLabels: Record<string, string> = {cvelist: "CVE Program", nvd: "NVD", kev: "CISA KEV", epss: "FIRST EPSS", kisa: "KISA", ghsa: "GitHub Advisory", debian: "Debian", alpine: "Alpine", go: "Go", rustsec: "RustSec", cwe: "CWE", capec: "CAPEC"};
export const sourceName = (id: string) => sourceLabels[id] || id;
// Some sources give a date without a time, which must not be shown as a time of day.
export const sourceDate = (value: string) => value.length === 10 ? value : formatSeoulDateTime(value);
/** What the reader must know about the age of the knowledge data. */
export const buildWarnings = (build: { clockBehind: boolean; old: boolean; ageDays: number }) => [
  build.clockBehind && "시계 이상: 이 서버의 시각이 지식 자료를 만든 시각보다 이릅니다.",
  build.old && `자료 오래됨: 지식 자료를 만든 지 ${build.ageDays}일이 지나 "영향 없음" 판정을 숨깁니다.`,
].filter((line): line is string => Boolean(line));
