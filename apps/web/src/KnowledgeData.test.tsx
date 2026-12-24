import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { KnowledgeDataPanel } from "./KnowledgeData";
import * as api from "./api";
import type { KnowledgeStatus } from "./api";
import type { VulnerabilityDataJob } from "./types";

vi.mock("./api", () => ({previewMode: false, fetchKnowledgeStatus: vi.fn(), uploadVulnerabilityData: vi.fn(), applyVulnerabilityDataJob: vi.fn(), rollbackKnowledge: vi.fn()}));
const release = (buildId: string) => ({buildId, builtAt: "2026-12-24T11:13:49+00:00", notAfter: "2027-03-24T11:55:54+00:00", keyId: "koda-2026"});
const active: KnowledgeStatus = {
  state: "active", available: true, expired: false, current: release("build-2"), previous: release("build-1"), keyIds: ["koda-2026"], brokenKeyIds: [], error: null, lastJob: null,
  sources: [{id: "nvd", dataDate: "2026-12-23T08:05:55+00:00", checkedAt: "2026-12-23T15:38:55+00:00", status: "stale"}, {id: "kisa", dataDate: "2026-12-22", checkedAt: "2026-12-23T15:40:49+00:00", status: "fresh"}],
};
const job: VulnerabilityDataJob = {id: "job-1", kind: "knowledge", action: "validate", state: "completed", attempts: 1, version: "build-3", release: release("build-3"), createdAt: "2026-12-24T12:00:00Z", updatedAt: "2026-12-24T12:01:00Z"};
const serve = (...statuses: Partial<KnowledgeStatus>[]) => {
  const mock = vi.mocked(api.fetchKnowledgeStatus);
  statuses.slice(0, -1).forEach(status => mock.mockResolvedValueOnce({...active, ...status}));
  mock.mockResolvedValue({...active, ...statuses.at(-1)});
};
const choose = (name: string, size?: number) => {
  const file = new File(["signed"], name);
  if (size !== undefined) Object.defineProperty(file, "size", {value: size});
  fireEvent.change(screen.getByLabelText("지식 자료 업로드·확인", {selector: "input"}), {target: {files: [file]}});
  return file;
};
const button = (name: string) => screen.getByRole("button", {name});

beforeEach(() => {
  serve({});
  for (const mock of [api.uploadVulnerabilityData, api.applyVulnerabilityDataJob, api.rollbackKnowledge]) vi.mocked(mock as typeof api.uploadVulnerabilityData).mockResolvedValue({...job, state: "running", version: null, release: null});
});
afterEach(() => {cleanup(); vi.resetAllMocks();});

it("shows both kept releases, their limits and which sources are old", async () => {
  render(<KnowledgeDataPanel />);
  expect(await screen.findByText("사용 중")).toBeInTheDocument();
  expect(screen.getByRole("row", {name: /적용된 자료 build-2 2026-12-24 20:13.* 2027-03-24 20:55.* koda-2026/})).toBeInTheDocument();
  expect(screen.getByRole("row", {name: /직전에 쓰던 자료 build-1/})).toBeInTheDocument();
  expect(screen.getByText("출처별 기준일 (2개, 오래됨 1개)")).toBeInTheDocument();
  expect(screen.getByText("NVD").closest("tr")).toHaveTextContent("오래됨");
  expect(screen.getByText("KISA").closest("tr")).toHaveTextContent(/KISA2026-12-222026-12-24 00:40.*기준일 내/);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("uploads, waits for the check, and applies only when asked", async () => {
  serve({}, {lastJob: {...job, state: "running", version: null, release: null}}, {lastJob: job}, {lastJob: {...job, id: "job-2", action: "apply", removedBuilds: ["build-1"]}, current: release("build-3")});
  render(<KnowledgeDataPanel />);
  await screen.findByText("사용 중");
  const file = choose("knowledge.7z");
  await waitFor(() => expect(api.uploadVulnerabilityData).toHaveBeenCalledWith("knowledge", file));
  expect(await screen.findByText(/확인하고 있습니다/)).toBeInTheDocument();
  for (const name of ["지식 자료 업로드·확인", "직전 자료로 되돌리기"]) expect(button(name)).toBeDisabled();
  const apply = await screen.findByRole("button", {name: "확인한 지식 자료 적용"}, {timeout: 3000});
  expect(screen.getByText(/아직 적용하지 않았습니다/)).toHaveTextContent("build-3");
  expect(screen.getByText(/반입 기한은 2027-03-24 20:55/)).toHaveTextContent("적용하면 직전에 쓰던 자료 build-1는 지워집니다.");
  expect(api.applyVulnerabilityDataJob).not.toHaveBeenCalled();
  fireEvent.click(apply);
  await waitFor(() => expect(api.applyVulnerabilityDataJob).toHaveBeenCalledWith("job-1"));
  expect(await screen.findByText(/적용했습니다/)).toBeInTheDocument();
  expect(screen.getByText("최근 두 개만 보관하므로 지운 빌드: build-1")).toBeInTheDocument();
  expect(screen.queryByRole("button", {name: "확인한 지식 자료 적용"})).not.toBeInTheDocument();
});

it("still shows why the last file was refused after the page is opened again", async () => {
  serve({state: "empty", current: null, previous: null, sources: [], lastJob: {...job, state: "failed", version: null, release: null, error: "지식 자료의 서명이 틀립니다."}});
  render(<KnowledgeDataPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent("서명이 틀립니다");
  expect(screen.getByText(/받지 못했습니다. 쓰던 자료는 바뀌지 않았습니다/)).toBeInTheDocument();
  expect(button("지식 자료 업로드·확인")).toBeEnabled();
});

it("goes back only after confirmation and names the build that was on screen", async () => {
  render(<KnowledgeDataPanel />);
  await screen.findByText("사용 중");
  fireEvent.click(button("직전 자료로 되돌리기"));
  expect(screen.getByRole("dialog")).toHaveTextContent(/build-2에서 직전에 쓰던 자료 build-1/);
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", {name: "취소"}));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  fireEvent.click(button("직전 자료로 되돌리기"));
  fireEvent.keyDown(screen.getByRole("button", {name: "취소"}), {key: "Escape"});
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(button("직전 자료로 되돌리기")).toHaveFocus();
  expect(api.rollbackKnowledge).not.toHaveBeenCalled();
  fireEvent.click(button("직전 자료로 되돌리기"));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", {name: "되돌리기"}));
  await waitFor(() => expect(api.rollbackKnowledge).toHaveBeenCalledWith("build-2"));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("cannot upload without a registered key and says what to do", async () => {
  serve({state: "empty", available: false, current: null, previous: null, sources: [], keyIds: []});
  render(<KnowledgeDataPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent("등록된 서명 공개키가 없어");
  expect(screen.getByText(/취약점 점검은 그대로 동작합니다/)).toBeInTheDocument();
  expect(button("지식 자료 업로드·확인")).toBeDisabled();
  expect(button("직전 자료로 되돌리기")).toBeDisabled();
});

it("shows expiry, unusable keys and accepted check failures, also before applying", async () => {
  const accepted = (buildId: string, reason: string) => ({...release(buildId), overrides: [{source: "kisa", check: "drop", reason}]});
  serve({expired: true, brokenKeyIds: ["koda-old"], current: accepted("build-2", "게시판 개편"), lastJob: {...job, release: accepted("build-3", "글 정리")}});
  render(<KnowledgeDataPanel />);
  expect(await screen.findByText(/반입 기한이 지난 자료/)).toBeInTheDocument();
  expect(screen.getByText(/쓸 수 없는 서명 공개키/)).toHaveTextContent("koda-old");
  expect(screen.getByText("KISA · drop: 게시판 개편").closest("div")).toHaveTextContent("빌드 build-2");
  expect(screen.getByText("KISA · drop: 글 정리").closest("div")).toHaveTextContent("빌드 build-3");
});

it("lets a damaged release be replaced or left", async () => {
  serve({state: "unavailable", available: false, error: "서명된 해시와 다른 파일입니다: knowledge.db", sources: []});
  render(<KnowledgeDataPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent("서명된 해시와 다른 파일입니다");
  expect(button("지식 자료 업로드·확인")).toBeEnabled();
  expect(button("직전 자료로 되돌리기")).toBeEnabled();
});

it("shows an accepted upload as waiting even if the next status request fails, and recovers by itself", async () => {
  serve({lastJob: {...job, id: "job-0", action: "apply"}});
  render(<KnowledgeDataPanel />);
  await screen.findByText("사용 중");
  vi.mocked(api.uploadVulnerabilityData).mockResolvedValue({...job, state: "queued", version: null, release: null});
  vi.mocked(api.fetchKnowledgeStatus).mockRejectedValueOnce(new Error("잠깐 끊김"));
  serve({lastJob: job});
  choose("knowledge.7z");
  expect(await screen.findByText(/잠깐 끊김/)).toBeInTheDocument();
  expect(screen.getByText(/파일 확인을 기다리고 있습니다/)).toBeInTheDocument();
  expect(screen.getByText(/portal-data-updater/)).toBeInTheDocument();
  expect(await screen.findByText(/아직 적용하지 않았습니다/, {}, {timeout: 3000})).toBeInTheDocument();
});

it("asks for the status once at a time and allows nothing meanwhile", async () => {
  render(<KnowledgeDataPanel />);
  expect(screen.getByText(/상태 확인 중/)).toBeInTheDocument();
  expect(button("지식 자료 상태 새로고침")).toBeDisabled();
  await screen.findByText("사용 중");
  let answer: (value: KnowledgeStatus) => void = () => {};
  vi.mocked(api.fetchKnowledgeStatus).mockReturnValueOnce(new Promise(resolve => {answer = resolve;}));
  fireEvent.click(button("지식 자료 상태 새로고침"));
  for (const name of ["지식 자료 상태 새로고침", "지식 자료 업로드·확인", "직전 자료로 되돌리기"]) expect(button(name)).toBeDisabled();
  answer(active);
  await waitFor(() => expect(button("지식 자료 상태 새로고침")).toBeEnabled());
  expect(api.fetchKnowledgeStatus).toHaveBeenCalledTimes(2);
});

it("allows nothing while the status is unknown, and keeps asking while a job runs", async () => {
  vi.mocked(api.fetchKnowledgeStatus).mockReset();
  vi.mocked(api.fetchKnowledgeStatus).mockRejectedValueOnce(new Error("Gateway Timeout"));
  serve({lastJob: {...job, state: "running"}}, {lastJob: {...job, state: "running"}}, {lastJob: job});
  render(<KnowledgeDataPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Gateway Timeout");
  expect(button("지식 자료 업로드·확인")).toBeDisabled();
  fireEvent.click(button("지식 자료 상태 새로고침"));
  expect(await screen.findByText(/확인하고 있습니다/)).toBeInTheDocument();
  vi.mocked(api.fetchKnowledgeStatus).mockRejectedValueOnce(new Error("잠깐 끊김"));
  expect(await screen.findByText(/아직 적용하지 않았습니다/, {}, {timeout: 8000})).toBeInTheDocument();
  expect(screen.queryByText(/잠깐 끊김/)).not.toBeInTheDocument();
}, 10000);

it.each([["knowledge.zip", undefined, "7Z 파일을 선택하세요"], ["knowledge.7z", 0, "최대 2GiB"], ["knowledge.7z", 2 * 1024 ** 3 + 1, "최대 2GiB"]])("refuses %s of %s bytes before sending it", async (name, size, text) => {
  render(<KnowledgeDataPanel />);
  await screen.findByText("사용 중");
  choose(name, size);
  expect(await screen.findByRole("alert")).toHaveTextContent(text);
  expect(api.uploadVulnerabilityData).not.toHaveBeenCalled();
});

it("shows a request that the server refused", async () => {
  vi.mocked(api.uploadVulnerabilityData).mockRejectedValue(new Error("취약점 데이터 파일이 업로드 제한을 초과했습니다"));
  render(<KnowledgeDataPanel />);
  await screen.findByText("사용 중");
  choose("knowledge.7z");
  expect(await screen.findByRole("alert")).toHaveTextContent("업로드 제한");
  expect(button("지식 자료 업로드·확인")).toBeEnabled();
});
