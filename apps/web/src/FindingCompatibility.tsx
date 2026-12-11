import { useEffect, useState } from "react";
import { request } from "./api";
import { formatSeoulDateTime } from "./format";
import { SourceFiles, SourceLink, type ReferenceItem } from "./OfficialCompatibilityEvidence";

export type CompatibilitySelection = {
  analysisId: string;
  findingIndex: number;
  version: string;
};

const labels = { conflict: "충돌", conditions_met: "확인한 제약 충족", insufficient: "근거 부족" };
const colors = { conflict: "critical", conditions_met: "low", insufficient: "medium" };
export type CompatibilityStatus = keyof typeof labels;
type Reference = Pick<ReferenceItem, "package" | "version" | "authority" | "files"> & {
  bundleId: string;
  collectedAt: string;
  checks: { status: CompatibilityStatus; detail: string }[];
};
type Result = {
  status: CompatibilityStatus;
  component: string | null;
  installedVersion: string | null;
  candidateVersion: string;
  message?: string;
  references: Reference[];
};

export function CompatibilityVerdict({ status }: { status: CompatibilityStatus }) {
  return <span className={`severity-pill ${colors[status]}`}>{labels[status]}</span>;
}

export function FindingCompatibility({ id, runId, selection }: {
  id: string;
  runId: string;
  selection: CompatibilitySelection;
}) {
  const [result, setResult] = useState<Result>();
  const [error, setError] = useState("");
  const { analysisId, findingIndex, version } = selection;
  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams({ analysisId, version });
    void request<Result>(`/api/v1/sbom-runs/${encodeURIComponent(runId)}/findings/${findingIndex}/compatibility?${query}`, { signal: controller.signal })
      .then(setResult)
      .catch((problem: unknown) => {
        if (!controller.signal.aborted) setError(problem instanceof Error ? problem.message : "호환성을 확인하지 못했습니다.");
      });
    return () => controller.abort();
  }, [analysisId, findingIndex, runId, version]);

  return <section id={id} aria-label={`제안 버전 ${version} 호환성 결과`} className="finding-compatibility">
    <div className="finding-compatibility-heading">
      <h4>제안 버전 {version} 호환성</h4>
      {result && <span role="status"><CompatibilityVerdict status={result.status} /></span>}
    </div>
    {error ? <p role="alert">{error}</p> : !result ? <p role="status">호환성 자료를 대조하는 중입니다.</p> : <>
      <p className="muted finding-compatibility-package">{result.component || "패키지 식별자 확인 안 됨"} · 현재 {result.installedVersion || "버전 확인 안 됨"}</p>
      {result.message && <p>{result.message}</p>}
      {result.references.map((reference) => <div key={`${reference.bundleId}/${reference.files[0]?.path}`} className="finding-compatibility-reference">
        <p><strong>{reference.package} {reference.version}</strong> · {reference.authority.organization} ·{" "}
          <SourceLink url={reference.authority.url} label={reference.authority.name} /> · 수집 {formatSeoulDateTime(reference.collectedAt)}</p>
        <ul>{reference.checks.map((check, index) => <li key={index}><CompatibilityVerdict status={check.status} /> <span>{check.detail}</span></li>)}</ul>
        <SourceFiles files={reference.files} />
      </div>)}
      {result.references.length > 0 && <p className="muted">현재 SBOM과 반입 선언을 대조한 결과입니다. 후보 적용 후 빌드·실행은 배포 환경에서 확인합니다.</p>}
    </>}
  </section>;
}
