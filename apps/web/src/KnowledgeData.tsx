import { useCallback, useEffect, useRef, useState } from "react";
import { applyVulnerabilityDataJob, fetchKnowledgeStatus, previewMode, rollbackKnowledge, uploadVulnerabilityData } from "./api";
import type { KnowledgeStatus } from "./api";
import { formatSeoulDateTime } from "./format";
import { ResizableTable } from "./ResizableTable";
import type { KnowledgeRelease, VulnerabilityDataJob } from "./types";

const errorMessage = (error: unknown) => error instanceof Error ? error.message : "요청 처리에 실패했습니다.";
const stateLabels = {active: "사용 중", empty: "지식 자료 없음", unavailable: "지식 자료를 사용할 수 없음"};
const sourceLabels: Record<string, string> = {cvelist: "CVE Program", nvd: "NVD", kev: "CISA KEV", epss: "FIRST EPSS", kisa: "KISA", ghsa: "GitHub Advisory", debian: "Debian", alpine: "Alpine", go: "Go", rustsec: "RustSec", cwe: "CWE", capec: "CAPEC"};
const sourceName = (id: string) => sourceLabels[id] || id;
// Some sources give a date without a time, which must not be shown as a time of day.
const sourceDate = (value: string) => value.length === 10 ? value : formatSeoulDateTime(value);

function Accepted({release}: {release: KnowledgeRelease}) {
  if (!release.overrides?.length) return null;
  return <div role="alert" className="drawer-error">빌드 {release.buildId}: 검사 기준을 넘었지만 만든 사람이 사유를 적고 허용했습니다.
    <ul>{release.overrides.map((item, index) => <li key={index}>{sourceName(item.source)} · {item.check}: {item.reason}</li>)}</ul></div>;
}

function JobResult({job}: {job: VulnerabilityDataJob}) {
  const action = job.action || "validate";
  const text = job.state === "queued" ? {validate: "파일 확인을 기다리고 있습니다.", apply: "적용을 기다리고 있습니다.", rollback: "되돌리기를 기다리고 있습니다."}
    : job.state === "running" ? {validate: "올린 파일을 확인하고 있습니다. 자료가 커서 몇 분 걸릴 수 있습니다.", apply: "확인한 자료를 적용하고 있습니다.", rollback: "직전 자료로 되돌리고 있습니다."}
    : job.state === "failed" ? {validate: "올린 파일을 받지 못했습니다. 쓰던 자료는 바뀌지 않았습니다.", apply: "적용하지 못했습니다.", rollback: "되돌리지 못했습니다."}
    : {validate: "확인을 마쳤습니다. 아직 적용하지 않았습니다.", apply: "적용했습니다.", rollback: "직전 자료로 되돌렸습니다."};
  return <>
    <p role="status"><strong>최근 작업</strong> · {text[action as keyof typeof text]}{job.version && ` · ${job.version}`} · {formatSeoulDateTime(job.updatedAt)}</p>
    {job.error && <p role="alert" className="drawer-error">{job.error}</p>}
    {job.state === "queued" && <p>오래 걸리면 다른 자료 작업이 진행 중인지, 자료 갱신 작업기(portal-data-updater)가 실행 중인지 확인하세요.</p>}
    {!!job.removedBuilds?.length && <p>최근 두 개만 보관하므로 지운 빌드: {job.removedBuilds.join(", ")}</p>}
  </>;
}

export function KnowledgeDataPanel() {
  const uploadInput = useRef<HTMLInputElement>(null);
  const [status, setStatus] = useState<KnowledgeStatus | null>(null);
  const [loadError, setLoadError] = useState("");
  const [loading, setLoading] = useState(!previewMode), [loads, setLoads] = useState(0);
  const rollbackButton = useRef<HTMLButtonElement>(null);
  const [busy, setBusy] = useState(""), [message, setMessage] = useState("");
  const [rollback, setRollback] = useState<{from: KnowledgeRelease; to: KnowledgeRelease} | null>(null);
  const load = useCallback(() => fetchKnowledgeStatus()
    .then(value => {setStatus(value); setLoadError("");})
    .catch(error => setLoadError(errorMessage(error)))
    .finally(() => {setLoading(false); setLoads(count => count + 1);}), []);
  const refresh = useCallback(() => {setLoading(true); return load();}, [load]);
  useEffect(() => {if (!previewMode) void load();}, [load]);
  const job = status?.lastJob;
  const working = job?.state === "queued" || job?.state === "running";
  useEffect(() => {
    // One request at a time: the first one after a change can take long, because the server hashes the new file.
    if (!working || loading) return;
    const timer = window.setTimeout(() => void refresh(), 1500);
    return () => window.clearTimeout(timer);
  }, [working, loading, loads, refresh]);

  async function run(label: string, action: () => Promise<VulnerabilityDataJob>) {
    setBusy(label); setMessage("");
    try {
      const job = await action();
      setStatus(value => value && {...value, lastJob: job}); // accepted, even if the next status request fails
    } catch (error) {setMessage(errorMessage(error));}
    setBusy("");
    await refresh();
  }
  function cancelRollback() {setRollback(null); rollbackButton.current?.focus();}
  function upload(file: File) {
    if (!/\.7z$/i.test(file.name)) return setMessage("knowledge_package.py로 만든 7Z 파일을 선택하세요.");
    if (!file.size || file.size > 2 * 1024 ** 3) return setMessage("비어 있지 않은 최대 2GiB 파일이어야 합니다.");
    void run("파일을 올리고 있습니다.", () => uploadVulnerabilityData("knowledge", file));
  }
  const editable = !!status && !loadError && !loading && !busy && !working;
  const canUpload = editable && status.keyIds.length > 0;
  const stale = status?.sources.filter(source => source.status === "stale").length || 0;
  return <section className="workflow-panel tracker-view tracker-data-panel" aria-label="지식 자료 관리">
    <div className="settings-panel-heading"><div><h2>지식 자료</h2>
    <p>CVE Program·NVD·GitHub·Debian·KISA 등이 취약점마다 밝힌 내용을 출처별로 모은 자료입니다. 취약점을 찾거나 건수를 세는 데는 쓰지 않습니다.</p></div></div>
    <div className="tracker-panel-body">
    {previewMode ? <p>샘플 화면에서는 실제 자료를 조회·업로드·적용하지 않습니다.</p> : <>
      <div className="button-row unified-data-actions">
        <button className="secondary" disabled={!!busy || loading} onClick={() => void refresh()}>지식 자료 상태 새로고침</button>
        <button className="secondary" aria-describedby="knowledge-archive-format" disabled={!canUpload} onClick={() => uploadInput.current?.click()}>지식 자료 업로드·확인</button>
        <input ref={uploadInput} hidden aria-label="지식 자료 업로드·확인" type="file" accept=".7z" disabled={!canUpload} onChange={event => {const file = event.target.files?.[0]; if (file) upload(file); event.target.value = "";}} />
        <button ref={rollbackButton} className="secondary" disabled={!editable || !status.current || !status.previous} onClick={() => setRollback({from: status!.current!, to: status!.previous!})}>직전 자료로 되돌리기</button>
      </div>
      <p id="knowledge-archive-format" className="muted">서명된 7Z 파일 하나, 최대 2GiB. 서명·기한·순서·내용을 확인한 뒤 따로 적용합니다.</p>
      {loadError && <p role="alert" className="drawer-error">지식 자료 상태를 조회하지 못했습니다. 잠시 뒤 새로고침하세요. {loadError}</p>}
      {loading && !working && <p role="status">지식 자료 상태 확인 중… 자료가 바뀐 뒤 처음에는 파일을 확인하느라 오래 걸릴 수 있습니다.</p>}
      {status && <>
        <p role="status">{stateLabels[status.state]}{status.state === "empty" && " · 취약점 점검은 그대로 동작합니다."}</p>
        {status.error && <p role="alert" className="drawer-error">{status.error}</p>}
        {!status.error && !status.keyIds.length && <p role="alert" className="drawer-error">등록된 서명 공개키가 없어 지식 자료를 올릴 수 없습니다. 공개키가 든 Tracker 업데이트를 먼저 적용하세요.</p>}
        {!!status.brokenKeyIds.length && <p role="alert" className="drawer-error">쓸 수 없는 서명 공개키가 있습니다: {status.brokenKeyIds.join(", ")}</p>}
        {status.expired && <p role="alert" className="drawer-error">반입 기한이 지난 자료입니다. 계속 쓸 수 있지만 새 자료를 준비하세요.</p>}
        {status.current && <Accepted release={status.current} />}
        {status.current && <div className="table-scroll"><ResizableTable><caption>보관 중인 지식 자료</caption><thead><tr><th>구분</th><th>빌드</th><th>만든 시각</th><th>반입 기한</th><th>서명 키</th></tr></thead><tbody>
          {([["적용된 자료", status.current], ["직전에 쓰던 자료", status.previous]] as const).map(([label, release]) => release && <tr key={label}><td>{label}</td><td>{release.buildId}</td><td>{formatSeoulDateTime(release.builtAt)}</td><td>{formatSeoulDateTime(release.notAfter)}</td><td>{release.keyId}</td></tr>)}
        </tbody></ResizableTable></div>}
        {!!status.sources.length && <details><summary>출처별 기준일 ({status.sources.length}개{stale > 0 && `, 오래됨 ${stale}개`})</summary>
          <p className="muted">출처마다 정한 기간(3~30일)이 지나면 오래됨으로 표시합니다. 오래된 자료도 계속 쓸 수 있습니다.</p>
          <div className="table-scroll"><ResizableTable><thead><tr><th>출처</th><th>원본 기준일</th><th>마지막 확인</th><th>상태</th></tr></thead><tbody>
            {status.sources.map(source => <tr key={source.id}><td>{sourceName(source.id)}</td><td>{sourceDate(source.dataDate)}</td><td>{sourceDate(source.checkedAt)}</td><td>{source.status === "stale" ? "오래됨" : "기준일 내"}</td></tr>)}
          </tbody></ResizableTable></div>
        </details>}
      </>}
      {busy && <p role="status" className="form-message">{busy}</p>}
      {message && <p role="alert" className="form-message">{message}</p>}
      {job && <JobResult job={job} />}
      {job?.action === "validate" && job.state === "completed" && job.release && <>
        <Accepted release={job.release} />
        <p>{formatSeoulDateTime(job.release.builtAt)}에 만든 자료이며 반입 기한은 {formatSeoulDateTime(job.release.notAfter)}입니다.{status?.previous && ` 적용하면 직전에 쓰던 자료 ${status.previous.buildId}는 지워집니다.`}</p>
        <div className="button-row unified-data-actions"><button className="primary" disabled={!editable} onClick={() => void run("적용을 요청하고 있습니다.", () => applyVulnerabilityDataJob(job.id))}>확인한 지식 자료 적용</button></div>
      </>}
    </>}
    {rollback && <div className="modal-backdrop" tabIndex={-1} onKeyDown={event => {if (event.key === "Escape") cancelRollback();}}><section className="modal tracker-purge-modal" role="dialog" aria-modal="true" aria-labelledby="knowledge-rollback-title"><header><h2 id="knowledge-rollback-title">직전 지식 자료로 되돌리기</h2></header>
      <form onSubmit={event => {event.preventDefault(); setRollback(null); void run("되돌리기를 요청하고 있습니다.", () => rollbackKnowledge(rollback.from.buildId));}}>
        <p>적용된 자료 {rollback.from.buildId}에서 직전에 쓰던 자료 {rollback.to.buildId}({formatSeoulDateTime(rollback.to.builtAt)}에 만듦)로 바꿉니다.</p>
        <p>직전 자료의 서명과 내용을 다시 확인하고 바꿉니다.{status?.available && " 적용된 자료는 지우지 않으므로 다시 돌아올 수 있습니다."}</p>
        <footer><button type="button" className="secondary" autoFocus onClick={cancelRollback}>취소</button><button type="submit" className="primary">되돌리기</button></footer>
      </form>
    </section></div>}
    </div>
  </section>;
}
