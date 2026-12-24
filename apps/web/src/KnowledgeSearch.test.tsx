import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { request } from "./api";
import KnowledgeSearchPanel from "./KnowledgeSearch";

vi.mock("./api", () => ({ request: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

const base = { state: "found", input: "x", build: { id: "build-1", builtAt: "2026-12-24T11:13:49+00:00", ageDays: 1, old: false, stale: [] as string[], clockBehind: false } };
const notice = (number: number, title = `공지 ${number}`) => ({ id: `KISA-B0000133-${number}`, posted: "2026-01-02", title, url: `https://www.boho.or.kr/${number}`, href: `https://www.boho.or.kr/${number}`, notes: [] as string[] });
const names = { ...base, kind: "name", exact: null, rows: null, total: 0, product: null, notices: Array.from({ length: 30 }, (_, index) => notice(index + 1)),
  linked: [{ id: "product:oz-report", names: ["oz report"] }, { id: "pkg:npm/oz", names: ["oz"] }], linkedMore: 7, named: [{ text: "포시에스 / oz", records: 3 }], namedMore: 0, picks: [["oz\u200b", "포시에스"]] };
const judged = { id: "CVE-2026-13149", title: "brace-expansion", result: "unaffected", headline: "영향 없음(GitHub)", unused: 1, unusedBy: ["CNA"], notes: [], sameName: [["brace-expansion 4 이하 영향 (KISA)"], ["CNA brace-expansion 5.0.6 이하 영향"]], ranges: [], fixed: ["2.1.2 (GitHub)"], kisaFixed: ["brace-expansion: 3.0 (KISA)"], notices: [notice(3)] };
const bundle = { ...base, kind: "package", purl: "pkg:npm/brace-expansion@2.1.7", product: "pkg:npm/brace-expansion", version: "2.1.7", notes: [], byVerdict: true, counts: { unaffected: 26 }, total: 26, rows: [judged], name: "brace-expansion", sameNameRecords: 10, quarantinedRecords: 0 };

const ask = async (text: string, answer: object) => {
  vi.mocked(request).mockImplementation(async path => path.includes("/vulnerability-evidence/") ? { state: "missing", id: text, build: base.build } : answer);
  fireEvent.change(screen.getByLabelText("통합 검색어"), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "검색" }));
  await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
};
const asked = () => vi.mocked(request).mock.calls.map(([path]) => new URL(path, "http://x"));

it("lists every KISA notice found by its words, in pages and with the full count", async () => {
  render(<KnowledgeSearchPanel />);
  expect(request).not.toHaveBeenCalled();
  await ask(" 한컴 ", names);
  expect(Object.fromEntries(asked()[0].searchParams)).toEqual({ q: "한컴", page: "1", size: "25" });
  const region = screen.getByRole("region", { name: "KISA 공지 검색 결과" });
  expect(region).toHaveTextContent("제목이나 제품 표에 이 글자가 있는 KISA 공지 (30건)");
  expect(within(region).getAllByRole("button", { name: /^공지 \d+$/ })).toHaveLength(25);
  fireEvent.click(within(region).getByRole("button", { name: "KISA 공지 다음 페이지" }));
  expect(within(region).getAllByRole("button", { name: /^공지 \d+$/ }).map(item => item.textContent)).toEqual(["공지 26", "공지 27", "공지 28", "공지 29", "공지 30"]);
  expect(within(region).getAllByRole("link")[0]).toHaveAttribute("rel", "noopener noreferrer");
  expect(screen.getByText(/맞는 이름이 7개 더 있습니다/)).toBeVisible();
});

it("picks a product by the name and vendor as the data has them, and goes back", async () => {
  render(<KnowledgeSearchPanel />);
  await ask("oz", names);
  vi.mocked(request).mockResolvedValue({ ...names, exact: "포시에스 / oz", total: 1, linked: [], named: [], picks: [], notices: [],
    rows: [{ id: "KISA-B0000133-8", title: "다른 공지", lines: [[], []], notices: [notice(8)], unread: false }, { id: "KISA-B0000133-9", title: "OZ 공지", lines: [Array.from({ length: 30 }, (_, index) => `oz 버전 ${index} (KISA)`), []], notices: [notice(9)], unread: true }] });
  fireEvent.click(screen.getByRole("button", { name: "포시에스 / oz" }));
  const table = await screen.findByRole("table", { name: "제품의 취약점" });
  expect([asked()[1].searchParams.get("q"), asked()[1].searchParams.get("vendor")]).toEqual(["oz\u200b", "포시에스"]);
  expect(within(table).getAllByText(/\(KISA\)$/)).toHaveLength(30); // never cut
  expect(within(table).getAllByText(/읽은 칸이 없음\(영향이 없다는 뜻은 아님\)/)).toHaveLength(1);
  expect(within(table).getAllByText("이 공지에서 읽은 버전은 CVE 줄에 있음")).toHaveLength(1);
  vi.mocked(request).mockResolvedValue(names);
  fireEvent.click(screen.getByRole("button", { name: "이전 검색" }));
  await screen.findByRole("region", { name: "KISA 공지 검색 결과" });
  expect(asked()[2].searchParams.has("vendor")).toBe(false);
  expect(screen.getByLabelText("통합 검색어")).toHaveValue("oz");
});

it("says who judged a package, keeps KISA apart and opens the evidence for that component", async () => {
  render(<KnowledgeSearchPanel />);
  await ask("pkg:npm/brace-expansion@2.1.7", bundle);
  const table = screen.getByRole("table", { name: "패키지의 취약점" });
  expect(within(table).getByText("영향 없음(GitHub)")).toHaveClass("severity-pill", "low");
  expect(table).toHaveTextContent("판정에 쓰지 않은 제품 진술 1개(CNA)");
  expect(within(table).getByText("이름이 같은 진술 1개(판정에 쓰지 않음)").closest("details")).toHaveTextContent("CNA brace-expansion 5.0.6 이하 영향");
  expect(within(table).getByText("brace-expansion 4 이하 영향 (KISA)")).toBeVisible(); // KISA is not folded away
  expect(within(table).getByText("brace-expansion: 3.0 (KISA)")).toBeVisible();
  vi.mocked(request).mockResolvedValue({ state: "missing", id: "CVE-2026-13149", build: base.build });
  fireEvent.click(within(table).getByRole("button", { name: "CVE-2026-13149" }));
  await screen.findByRole("region", { name: "CVE-2026-13149 출처별 근거" });
  expect(asked()[1].pathname).toBe("/api/v1/vulnerability-evidence/CVE-2026-13149");
  expect(asked()[1].searchParams.get("purl")).toBe("pkg:npm/brace-expansion@2.1.7");
  // The next page asks the server and leaves this one on screen until it is here.
  let arrive: (value: object) => void = () => undefined;
  vi.mocked(request).mockReturnValue(new Promise(resolve => { arrive = resolve; }));
  fireEvent.click(screen.getByRole("button", { name: "취약점 다음 페이지" }));
  expect(asked()[2].searchParams.get("page")).toBe("2");
  expect(screen.getByRole("table", { name: "패키지의 취약점" })).toBeVisible();
  arrive({ ...bundle, rows: [{ ...judged, id: "CVE-2020-1" }] });
  expect(await screen.findByRole("button", { name: "CVE-2020-1" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "‘brace-expansion’ 이름으로 찾기" }));
  expect(asked()[3].searchParams.get("q")).toBe("brace-expansion");
});

it("starts at the first page again after another page size, also in the searches before", async () => {
  render(<KnowledgeSearchPanel />);
  await ask("pkg:npm/a@1", { ...bundle, total: 75 });
  fireEvent.click(screen.getByRole("button", { name: "취약점 다음 페이지" }));
  await ask("pkg:npm/b@1", { ...bundle, total: 75 });
  fireEvent.change(screen.getByLabelText("취약점 페이지당 행 수"), { target: { value: "100" } });
  await waitFor(() => expect(asked()).toHaveLength(4));
  fireEvent.click(screen.getByRole("button", { name: "이전 검색" }));
  await waitFor(() => expect(asked()).toHaveLength(5));
  expect(Object.fromEntries(asked()[4].searchParams)).toEqual({ q: "pkg:npm/a@1", page: "1", size: "100" });
});

it("opens a number at once and never calls an empty result safe", async () => {
  render(<KnowledgeSearchPanel />);
  await ask("kisa-b0000133-1", { ...base, kind: "id", id: "KISA-B0000133-1" });
  await ask("kisa-b0000133-1", { ...base, kind: "id", id: "KISA-B0000133-1" }); // the evidence is read again too
  await waitFor(() => expect(asked().filter(url => url.pathname.includes("/vulnerability-evidence/")).length).toBeGreaterThan(1));
  expect(asked()[1].pathname).toBe("/api/v1/vulnerability-evidence/KISA-B0000133-1");
  await ask("없는이름", { ...names, linked: [], linkedMore: 0, named: [], picks: [], notices: [] });
  expect(screen.getByText("이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.")).toBeVisible();
  await ask("pkg:npm/none@1", { ...bundle, total: 0, rows: [], counts: {} });
  expect(screen.getByText("이 패키지에 대한 주장이 이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.")).toBeVisible();
  await ask("cpe:2.3:a:none:none", { ...base, kind: "product", productId: "cpe:2.3:a:none:none", versionIgnored: false, product: null, rows: null, total: 0, notices: [notice(1)], name: "none", sameNameRecords: 0, quarantinedRecords: 2 });
  expect(screen.getByText("이 제품 ID는 이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.")).toBeVisible();
  expect(screen.getByText(/격리한 자료 2건/)).toBeVisible();
});

it("tells apart no data, unreadable data, old data and a refused input", async () => {
  render(<KnowledgeSearchPanel />);
  await ask("a", { state: "empty" });
  expect(screen.getByText(/지식 자료 없음/)).toBeVisible();
  await ask("b", { state: "unavailable" });
  expect(screen.getByRole("alert")).toHaveTextContent("지식 자료를 읽지 못했습니다");
  await ask("b", { ...bundle, build: { ...base.build, stale: ["ghsa", "nvd"] }, counts: { affected: 4, none: 6 } }); // the same words ask again
  expect(await screen.findByText(/오래된 출처: GitHub Advisory, NVD\./)).toBeVisible();
  expect(screen.getByText("영향 4건 · 판정 없음(이유는 줄마다) 6건")).toBeVisible();
  await ask("c", { ...bundle, build: { ...base.build, old: true, ageDays: 31 }, byVerdict: false });
  expect(screen.getByText(/자료 오래됨/)).toBeVisible();
  expect(screen.getByText(/새 번호부터 보여 줍니다/)).toBeVisible();
  vi.mocked(request).mockRejectedValue(new Error("PURL 문법에 맞지 않음"));
  fireEvent.change(screen.getByLabelText("통합 검색어"), { target: { value: "pkg:x" } });
  fireEvent.click(screen.getByRole("button", { name: "검색" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("PURL 문법에 맞지 않음"));
  vi.mocked(request).mockResolvedValue(bundle);
  fireEvent.click(screen.getByRole("button", { name: "다시 조회" }));
  expect(await screen.findByRole("table", { name: "패키지의 취약점" })).toBeVisible();
});
