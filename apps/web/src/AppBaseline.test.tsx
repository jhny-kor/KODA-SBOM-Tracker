import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import { fetchActiveCveBaseline, fetchRun, fetchRunComponents, fetchRunFindings, fetchRuns } from "./api";
import { demoRuns } from "./demo";

vi.mock("./api", async (importOriginal) => ({
  ...await importOriginal<typeof import("./api")>(),
  demoMode: false,
  previewMode: false,
  standaloneMode: false,
  resumeSession: vi.fn().mockResolvedValue({
    user: { id: "reader", username: "reader", role: "viewer", active: true, permissions: ["runs.view"] },
  }),
  fetchActiveCveBaseline: vi.fn(),
  fetchRuns: vi.fn(),
  fetchRun: vi.fn(),
  fetchRunComponents: vi.fn(),
  fetchRunFindings: vi.fn(),
}));

beforeEach(() => {
  window.history.replaceState(null, "", "/?page=runs");
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

it.each([
  ["2026-11-07", "2026-11-07"],
  [null, "확인 필요"],
])("uses the active NVD date (%s) while keeping the historical run date", async (date, headerDate) => {
  const run = { ...demoRuns[0], cveDataAsOf: "2026-08-24" };
  vi.mocked(fetchRuns).mockResolvedValue({ items: [run], page: 1, size: 10, total: 1 });
  vi.mocked(fetchActiveCveBaseline).mockResolvedValue({ cveDataAsOf: date });

  render(<App />);

  expect(await screen.findByText(`활성 CVE 기준일: ${headerDate}`)).toBeInTheDocument();
  const table = await screen.findByRole("table");
  expect(await within(table).findByRole("cell", { name: "2026-08-24" })).toBeInTheDocument();
});

it("opens and closes the evidence of one finding, and has none for a private vulnerability", async () => {
  window.history.replaceState(null, "", "/?page=runs&runId=run-1");
  const run = { ...demoRuns[0], id: "run-1" };
  const analysis = { id: "analysis", revision: 1, state: "completed", trigger: "upload", findings: [], createdAt: run.createdAt };
  vi.mocked(fetchRuns).mockResolvedValue({ items: [run], page: 1, size: 10, total: 1 });
  vi.mocked(fetchActiveCveBaseline).mockResolvedValue({ cveDataAsOf: null });
  vi.mocked(fetchRun).mockResolvedValue({ ...run, components: [], analyses: [analysis] } as unknown as Awaited<ReturnType<typeof fetchRun>>);
  vi.mocked(fetchRunComponents).mockResolvedValue({ items: [], page: 1, size: 10, total: 0 });
  vi.mocked(fetchRunFindings).mockResolvedValue({ page: 1, size: 10, total: 2, items: [
    { canonicalId: "CVE-2021-44228", component: "log4j-core", findingAnalysisId: "analysis", findingIndex: 7 },
    { canonicalId: "KPVE-1", sourceKind: "private_vulnerability", findingAnalysisId: "analysis", findingIndex: 8 }] });
  const fetching = vi.fn(async (url: RequestInfo | URL) => String(url).includes("/evidence?")
    ? new Response(JSON.stringify({ state: "empty" }), { headers: { "Content-Type": "application/json" } }) : new Response("{}", { status: 404 }));
  vi.stubGlobal("fetch", fetching);
  render(<App />);
  const button = await screen.findByRole("button", { name: "CVE-2021-44228 출처별 근거" });
  expect(screen.getAllByRole("button", { name: /출처별 근거/ })).toHaveLength(1);
  fireEvent.click(button);
  expect(await screen.findByText(/지식 자료 없음/)).toBeVisible();
  expect(button).toHaveAttribute("aria-expanded", "true");
  expect(fetching.mock.calls.map(([url]) => String(url))).toContain("/api/v1/sbom-runs/run-1/findings/7/evidence?analysisId=analysis");
  fireEvent.click(button);
  expect(screen.queryByText(/지식 자료 없음/)).not.toBeInTheDocument();
});
