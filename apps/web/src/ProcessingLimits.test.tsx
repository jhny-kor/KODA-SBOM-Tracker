import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { request } from "./api";
import { ProcessingLimitsPanel } from "./ProcessingLimits";

vi.mock("./api", () => ({ previewMode: false, request: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });
const MiB = 1024 * 1024;
const view = { memoryBytes: 8 * 1024 * MiB, memorySource: "container", updatedBy: null, updatedAt: null, items: [
  { key: "maxSbomComponents", label: "회차당 구성요소 수", unit: "개", envName: "TRACKER_MAX_SBOM_COMPONENTS", serverDefault: 50000, webValue: null, effective: 50000, recommended: 228000, maximum: 228000 },
  { key: "maxSbomSummaryBytes", label: "대용량 문서 구성요소 요약 크기", unit: "bytes", envName: "TRACKER_MAX_SBOM_SUMMARY_BYTES", serverDefault: 48 * MiB, webValue: null, effective: 48 * MiB, recommended: 1218 * MiB, maximum: 1218 * MiB },
] };

it("fills recommended maximums and sends byte limits in bytes", async () => {
  vi.mocked(request).mockResolvedValue(view);
  render(<ProcessingLimitsPanel />);
  expect(await screen.findByText(/사용 가능 메모리 8 GB/)).toBeInTheDocument();
  expect(screen.getAllByText("48 MB")).toHaveLength(2);
  expect(screen.getByText("1.2 GB")).toBeInTheDocument();
  expect(screen.queryByText(/MiB|GiB/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "권장 최대값으로 채우기" }));
  expect(screen.getByRole("spinbutton", { name: /요약 크기 웹 설정값/ })).toHaveValue(1218);
  fireEvent.click(screen.getByRole("button", { name: "처리 한도 저장" }));
  await waitFor(() => expect(request).toHaveBeenLastCalledWith("/api/v1/settings/processing-limits", expect.objectContaining({ method: "PUT" })));
  const body = JSON.parse(vi.mocked(request).mock.lastCall![1]!.body as string);
  expect(body).toEqual({ values: { maxSbomComponents: 228000, maxSbomSummaryBytes: 1218 * MiB } });
  expect(await screen.findByRole("status")).toHaveTextContent("저장했습니다");
});

it("resets every web value to the server setting", async () => {
  vi.mocked(request).mockResolvedValue(view);
  render(<ProcessingLimitsPanel />);
  fireEvent.click(await screen.findByRole("button", { name: "서버 설정값으로 되돌리기" }));
  await waitFor(() => expect(JSON.parse(vi.mocked(request).mock.lastCall![1]!.body as string)).toEqual({ values: { maxSbomComponents: null, maxSbomSummaryBytes: null } }));
});

