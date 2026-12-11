import { Fragment, useEffect, useId, useMemo, useRef, useState } from "react";
import { request } from "./api";
import { DetailPagination } from "./DetailPagination";
import { CompatibilityVerdict, FindingCompatibility, type CompatibilityStatus } from "./FindingCompatibility";
import { ResizableTable } from "./ResizableTable";
import { RunDetailCard } from "./RunDetailCard";

type SummaryItem = {
  findingIndex: number;
  vulnerabilityIds: string[];
  component: string | null;
  installedVersion: string | null;
  candidateVersion: string;
  status: CompatibilityStatus;
  message?: string;
  reasons: string[];
};
type Summary = { items: SummaryItem[]; analysisId: string };
const filters = [
  { value: "all", label: "전체" },
  { value: "conflict", label: "충돌" },
  { value: "conditions_met", label: "확인한 제약 충족" },
  { value: "insufficient", label: "근거 부족" },
] as const;
type Filter = typeof filters[number]["value"];

export function CompatibilitySummaryCard({ runId, analysisId }: { runId: string; analysisId: string }) {
  const [summary, setSummary] = useState<Summary>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [selected, setSelected] = useState<string>();
  const detailId = useId();
  const activeRequest = useRef<AbortController | null>(null);
  useEffect(() => () => activeRequest.current?.abort(), []);

  const groups = useMemo(() => {
    const byStatus: Record<Filter, SummaryItem[]> = { all: summary?.items ?? [], conflict: [], conditions_met: [], insufficient: [] };
    for (const item of byStatus.all) byStatus[item.status].push(item);
    return byStatus;
  }, [summary]);
  const items = groups[filter];

  async function checkAll() {
    activeRequest.current?.abort();
    const controller = new AbortController();
    activeRequest.current = controller;
    setBusy(true);
    setError("");
    try {
      const query = new URLSearchParams({ analysisId });
      const result = await request<Summary>(`/api/v1/sbom-runs/${encodeURIComponent(runId)}/compatibility-summary?${query}`, { signal: controller.signal });
      if (!controller.signal.aborted) {
        setSummary(result);
        setPage(1);
        setSelected(undefined);
      }
    } catch (problem) {
      if (!controller.signal.aborted) setError(problem instanceof Error ? problem.message : "전체 호환성을 확인하지 못했습니다.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function changePage(nextPage: number) {
    setPage(nextPage);
    setSelected(undefined);
  }

  return <RunDetailCard title="호환성 전체 검토" className="compatibility-summary-card" actions={
    <button type="button" className="secondary compact" disabled={busy} onClick={() => void checkAll()}>
      {busy ? "확인 중…" : summary ? "다시 확인" : "전체 확인"}
    </button>
  }>
    {error && <p role="alert">{error}</p>}
    {busy && <p role="status">이 회차의 제안 버전을 대조하는 중입니다.</p>}
    {!summary && !busy && !error && <p className="muted">이 회차의 모든 제안 버전을 반입한 호환성 자료와 대조합니다.</p>}
    {summary && <>
      <div className="compatibility-summary-filters" role="group" aria-label="호환성 판정 필터">
        {filters.map(({ value, label }) => <button type="button" key={value} className="secondary compact"
          aria-pressed={filter === value} onClick={() => { setFilter(value); changePage(1); }}>
          {label} {groups[value].length.toLocaleString()}건
        </button>)}
      </div>
      <div className="table-scroll" role="region" aria-label="전체 호환성 검토 표 가로 스크롤" tabIndex={0}>
        <ResizableTable className="compatibility-summary-table">
          <thead><tr><th>취약점 ID</th><th>구성요소</th><th>현재 버전</th><th>제안 버전</th><th>판정</th><th>근거</th></tr></thead>
          <tbody>
            {items.slice((page - 1) * pageSize, page * pageSize).map(item => {
              const rowId = `${item.findingIndex}:${item.candidateVersion}`;
              const expanded = rowId === selected;
              return <Fragment key={rowId}>
                <tr>
                  <td className="mono">{item.vulnerabilityIds.join(", ") || "—"}</td>
                  <td className="mono">{item.component || "—"}</td>
                  <td>{item.installedVersion || "—"}</td>
                  <td>{item.candidateVersion}</td>
                  <td><CompatibilityVerdict status={item.status} /></td>
                  <td><div className="compatibility-summary-evidence">
                    <span>{item.message || item.reasons[0] || "—"}</span>
                    <button type="button" className="secondary compact compatibility-compact-button"
                      aria-label={`${item.vulnerabilityIds.join(", ")} ${item.candidateVersion} 근거 상세`}
                      aria-expanded={expanded} aria-controls={expanded ? detailId : undefined}
                      onClick={() => setSelected(expanded ? undefined : rowId)}>상세</button>
                  </div></td>
                </tr>
                {expanded && <tr><td colSpan={6}>
                  <FindingCompatibility id={detailId} runId={runId} selection={{
                    analysisId: summary.analysisId, findingIndex: item.findingIndex, version: item.candidateVersion,
                  }} />
                </td></tr>}
              </Fragment>;
            })}
            {!items.length && <tr><td colSpan={6}>{groups.all.length ? "선택한 판정에 해당하는 제안 버전이 없습니다." : "확인할 제안 버전이 없습니다."}</td></tr>}
          </tbody>
        </ResizableTable>
      </div>
      <DetailPagination total={items.length} page={page} pageSize={pageSize} label="전체 호환성 검토" onPage={changePage}
        onPageSize={size => { setPageSize(size); changePage(1); }} />
    </>}
  </RunDetailCard>;
}
