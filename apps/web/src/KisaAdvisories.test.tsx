import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { request } from "./api";
import KisaAdvisoriesPanel from "./KisaAdvisories";

vi.mock("./api", () => ({ previewMode: false, request: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

const item = { board: "B0000133", nttId: "2", title: "한컴오피스 보안 업데이트 권고", noticeDate: "2026-01-02", url: "https://www.boho.or.kr/2", cves: [], products: [], notes: ["첨부 1개 있음, 원문에서 확인"] };
const page = { sources: [], items: [item], total: 1, page: 1, size: 10 };

it("lists notices without a CVE from the knowledge data, even if the reference data has no KISA", async () => {
  vi.mocked(request).mockResolvedValue({ ...page, knowledge: { state: "found", count: 2882, withoutCve: 770, dataDate: "2026-12-24", stale: false } });
  render(<KisaAdvisoriesPanel />);
  const row = (await screen.findByRole("link")).closest("tr");
  expect(row).toHaveTextContent("보안공지적히지 않음한컴오피스 보안 업데이트 권고첨부 1개 있음, 원문에서 확인원문 확인원문 확인");
  expect(screen.getByText(/2,882건\(CVE가 적히지 않은 770건 포함\)/)).toBeVisible();
});

it("shows a notice whose address may not be opened, without a link", async () => {
  vi.mocked(request).mockResolvedValue({ ...page, items: [{ ...item, url: null }], knowledge: { state: "found", count: 1, withoutCve: 1, dataDate: "2026-12-24", stale: false } });
  render(<KisaAdvisoriesPanel />);
  expect(await screen.findByText(item.title)).toBeVisible();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});

it("tells a CVE that is only mentioned and versions whose pairs the notice does not tell", async () => {
  vi.mocked(request).mockResolvedValue({ ...page, items: [{ ...item, cves: ["CVE-2026-1", "CVE-2026-2"], mentioned: ["CVE-2026-2"], products: [{ cve: "", product: "x", affected: "1, 2", fixed: "3", note: "짝은 원문에서 확인" }] }],
    knowledge: { state: "found", count: 1, withoutCve: 0, dataDate: "2026-12-24", stale: false } });
  render(<KisaAdvisoriesPanel />);
  const row = (await screen.findByRole("link")).closest("tr");
  expect(row).toHaveTextContent("CVE-2026-1CVE-2026-2 (언급만 함)");
  expect(row).toHaveTextContent("x · 영향 1, 2 · 해결 3 · 짝은 원문에서 확인");
});

it("says that notices without a CVE are missing when there is no knowledge data", async () => {
  vi.mocked(request).mockResolvedValue({ ...page, sources: [{ id: "kisa-B0000133", dataDate: "2026-12-20", fetchedAt: "", status: "fresh", recordCount: 1 }], knowledge: { state: "empty" } });
  render(<KisaAdvisoriesPanel />);
  expect(await screen.findByText("지식 자료가 없어 CVE가 적히지 않은 KISA 공지는 아래 목록에 없습니다.")).toBeVisible();
});
