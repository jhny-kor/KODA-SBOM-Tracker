import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { request } from "./api";
import { KnowledgeEvidence, type Evidence } from "./KnowledgeEvidence";

vi.mock("./api", () => ({ request: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

const origin = { record: "nvd:CVE-2021-44228", place: "/a", rule: null };
const row = { ...origin, kind: "status" as const, text: "2.15.0 미만 영향", full: null, product: "pkg:maven/log4j-core", mark: "", gone: false, own: false, sameName: false };
const link = { url: "https://example.com/fix", href: "https://example.com/fix", said: ["CNA (patch)"], kinds: ["help" as const], notes: [] };
const found: Evidence = {
  state: "found", asked: "CVE-2021-44228", id: "CVE-2021-44228", build: { id: "build-1", builtAt: "2026-12-24T11:13:49+00:00", ageDays: 1, old: false, stale: [], clockBehind: false },
  kind: "vulnerability", covers: { describes: [], mentions: [] }, attackPatterns: [],
  title: "Apache Log4j2 JNDI", otherIds: ["GHSA-jfh8-c2jp-5v3q"], quarantined: false, withdrawn: [], replacedBy: [], tags: [], component: true,
  verdict: { result: "affected", headline: "영향(GitHub)", product: "pkg:maven/log4j-core", version: "2.14.1", unused: 2, unusedBy: ["CNA", "NVD"], notes: [], sameName: [Array.from({ length: 7 }, (_, index) => `KISA log4j-core ${index} 영향`), Array.from({ length: 7 }, (_, index) => `CNA log4j-core ${index} 영향`)], fixed: ["2.15.0 (GitHub)"] },
  otherFixed: 0, kisaFixed: ["Apache Log4j: 2.15.0 이상 (KISA)"],
  notices: [{ id: "KISA-1", posted: "2021-12-11", title: "Log4j 보안 업데이트", url: "https://www.boho.or.kr/1", href: "https://www.boho.or.kr/1", notes: [], versions: Array.from({ length: 30 }, (_, index) => `해결 버전 ESXi: 7.${index} (KISA)`) }],
  severity: "CVSS 3.1 10.0 — CNA", assessments: [{ ...origin, kind: "cvss", text: "CVSS 3.1 10.0 — CNA" }, { ...origin, kind: "exploit_catalog", text: "실제 악용 확인(KEV) 등재 2021-12-10" }, { ...origin, kind: "epss", text: "EPSS 0.97" }],
  weaknesses: ["CWE-502 (CNA)"], issues: ["점수가 출처마다 다름"],
  statements: [
    { who: "GitHub", source: "ghsa", kisa: false, rows: [{ ...row, own: true, text: "내 제품 영향", full: "내 제품 범위 전부" }, ...Array.from({ length: 25 }, (_, index) => ({ ...row, text: `다른 진술 ${index}` }))] },
    { who: "KISA", source: "kisa", kisa: true, rows: Array.from({ length: 25 }, (_, index) => ({ ...row, text: `KISA 진술 ${index}`, rule: "KISA-PRODUCT" })) },
  ],
  links: [link, { ...link, url: "javascript:alert(1)", href: null }, { ...link, url: "https://example.com/poc", href: "https://example.com/poc", kinds: ["exploit"] }],
  sources: [{ id: "nvd", publisher: "NIST", license: "Public domain", dataDate: "2026-12-23", stale: true }, { id: "ghsa", publisher: "GitHub", license: "CC-BY-4.0", dataDate: "2026-12-23", stale: false }],
};
const show = async (answer: object, props = {}) => {
  vi.mocked(request).mockResolvedValue(answer);
  render(<KnowledgeEvidence id="evidence" name="CVE-2021-44228" path="/evidence" {...props} />);
  await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
  return screen.getByRole("region", { name: "CVE-2021-44228 출처별 근거" });
};

it("says who judged, keeps KISA apart and never cuts what KISA wrote", async () => {
  const panel = await show(found, { detectionDate: "2026-12-23", description: "JNDI features" });
  expect(within(panel).getByText("영향(GitHub)")).toHaveClass("severity-pill", "critical");
  expect(panel).toHaveTextContent("판정에 쓰지 않은 제품 진술 2개(CNA, NVD)");
  const named = screen.getByRole("group", { name: "이름이 같은 진술" });
  expect(within(named).getAllByText(/^KISA/)).toHaveLength(7);
  expect(within(named).getAllByText(/^CNA/)).toHaveLength(5);
  expect(within(named).getByText("나머지 2건 보기")).toBeVisible();
  expect(within(panel).getByText("KISA 제안 버전").nextElementSibling).toHaveTextContent("Apache Log4j: 2.15.0 이상 (KISA)");
  expect(within(panel).getByText("설명").nextElementSibling).toHaveTextContent("NVD(탐지 자료, 기준일 2026-12-23)");
  const loose = within(within(panel).getByText("관련 KISA 공지").nextElementSibling as HTMLElement).getAllByText(/해결 버전 ESXi: 7\.\d+ \(KISA\)/);
  expect(loose).toHaveLength(30);
  for (const line of loose) expect(line).toBeVisible();
  expect(within(panel).getByText("실제 악용").nextElementSibling).toHaveTextContent(/^실제 악용 확인\(KEV\) 등재 2021-12-10$/);
  expect(within(panel).getByText("악용 예측").nextElementSibling).toHaveTextContent(/^EPSS 0.97$/);
  expect(screen.queryByRole("list", { name: "주의" })).not.toBeInTheDocument();
  expect(within(screen.getByRole("region", { name: "KISA 진술" })).getAllByRole("listitem")).toHaveLength(25);
  const github = screen.getByRole("region", { name: "GitHub 진술" });
  expect(within(github).getByText(/내 제품 영향/)).toBeVisible();
  expect(within(github).getByText("줄이지 않은 범위 보기").closest("details")).toHaveTextContent("내 제품 범위 전부");
  expect(within(github).queryByText(/다른 진술 24/)).not.toBeInTheDocument();
  const more = within(github).getByText("나머지 5건 보기");
  fireEvent.click(more);
  expect(within(github).getByText(/다른 진술 24/)).toBeInTheDocument();
  expect(more).toHaveTextContent("처음 20건만 보기"); // the same button, so the focus is not lost
});

it("offers only safe addresses for clicking and marks exploit links", async () => {
  const panel = await show(found);
  const links = within(panel).getAllByRole("link", { hidden: true });
  expect(links.map(item => item.getAttribute("href"))).toEqual(["https://www.boho.or.kr/1", "https://example.com/fix", "https://example.com/poc"]);
  for (const item of links) { expect(item).toHaveAttribute("rel", "noopener noreferrer"); expect(item).toHaveAttribute("target", "_blank"); }
  expect(within(panel).getByText("javascript:alert(1)").tagName).toBe("SPAN");
  expect(within(panel).getByText("https://example.com/poc").closest("details")).toHaveTextContent("공격 코드가 있다고 확인한 것이 아니며");
});

it("never calls a missing fix or a missing record safe", async () => {
  const nothing = { ...found, verdict: { ...found.verdict!, result: null, headline: "이 제품에 대한 주장 없음", fixed: [] }, kisaFixed: [], otherFixed: 3 };
  let panel = await show(nothing);
  expect(within(panel).getByText("해결 버전").nextElementSibling).toHaveTextContent("이 구성요소의 해결 버전을 적은 출처 없음 · 다른 제품의 해결 버전 3건은 아래 출처별 진술에 있음");
  expect(within(panel).getByText("KISA 제안 버전").nextElementSibling).toHaveTextContent("해결 버전 없음 · 아래 KISA 공지의 버전과 원문에서 확인");
  expect(panel).not.toHaveTextContent("패치 없음");
  cleanup();
  panel = await show({ state: "missing", id: "CVE-1999-99999", build: found.build });
  expect(panel).toHaveTextContent("영향이 없다는 뜻은 아닙니다");
});

it("warns about old data, a clock that is behind and dates that are far apart", async () => {
  await show({ ...found, asked: "CVE-2021-1", build: { ...found.build, old: true, ageDays: 31, clockBehind: true }, withdrawn: ["철회됨 CVE-2021-44228: 시각 없음"], quarantined: true }, { detectionDate: "2026-12-10" });
  const warnings = within(screen.getByRole("list", { name: "주의" })).getAllByRole("listitem").map(item => item.textContent);
  expect(warnings).toHaveLength(6);
  expect(warnings.join()).toMatch(/시계 이상.*31일.*7일 넘게 다릅니다.*해석 격리됨.*CVE-2021-1이\(가\) 없어.*CVE-2021-44228의 자료.*,철회됨/);
});

it("does not call withdrawn statements about this component another product's", async () => {
  await show({ ...found, statements: [{ who: "GitHub", source: "ghsa", kisa: false, rows: [{ ...row, own: true, gone: true, mark: "[철회됨]" }] }] });
  const github = screen.getByRole("region", { name: "GitHub 진술" });
  expect(within(github).getByText(/2\.15\.0 미만 영향 \[철회됨\]/)).toBeVisible();
  expect(github).not.toHaveTextContent("다른 제품");
});

it.each([["empty", "지식 자료 없음"], ["unavailable", "관리자에게"]])("says that scanning is not affected when the knowledge is %s", async (state, text) => {
  const panel = await show({ state });
  expect(panel).toHaveTextContent(text);
  expect(panel).toHaveTextContent("취약점 점검은 그대로 동작합니다");
});

it("shows why the request failed", async () => {
  vi.mocked(request).mockRejectedValue(new Error("권한이 없습니다"));
  render(<KnowledgeEvidence id="evidence" name="CVE-2021-44228" path="/evidence" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("권한이 없습니다");
});

it("shows a KISA notice without a CVE and every CVE of a notice, and does not say that nobody wrote a fix", async () => {
  const notice = { ...found, asked: "KISA-B0000133-1", id: "KISA-B0000133-1", kind: "advisory" as const, verdict: null, component: undefined, title: "한컴오피스 보안 업데이트 권고", kisaFixed: [], statements: [], severity: null, assessments: [] };
  let panel = await show(notice);
  expect(within(panel).getByText("다루는 취약점").nextElementSibling).toHaveTextContent("CVE 번호가 적히지 않은 공지");
  expect(panel).toHaveTextContent("이 공지에서 제품 상태로 읽은 칸이 없습니다. 원문에서 확인하세요. 영향이 없다는 뜻은 아닙니다.");
  expect(panel).not.toHaveTextContent("적은 출처 없음");
  expect(panel).not.toHaveTextContent("점수 없음");
  cleanup();
  const onSearch = vi.fn();
  panel = await show({ ...notice, covers: { describes: Array.from({ length: 30 }, (_, index) => `CVE-2026-${1000 + index}`), mentions: ["CVE-2026-9999"] } }, { onSearch });
  expect(within(panel).getAllByRole("button", { name: /^CVE-2026-1/ })).toHaveLength(30);
  fireEvent.click(within(panel).getByRole("button", { name: "CVE-2026-9999" }));
  expect(onSearch).toHaveBeenCalledWith("CVE-2026-9999");
});

it("shows an entry of the CWE list as what it is", async () => {
  const panel = await show({ ...found, id: "CWE-79", kind: "weakness", title: "Cross-site Scripting", attackPatterns: ["CAPEC-63"] });
  expect(panel).toHaveTextContent("약점(CWE) 목록의 항목입니다");
  expect(panel).toHaveTextContent("공격 패턴: CAPEC-63");
  expect(panel).not.toHaveTextContent("영향");
});
