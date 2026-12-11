import { useEffect, useState, type FormEvent } from "react";
import { previewMode, request } from "./api";

type LimitItem = { key: string; label: string; unit: "개" | "bytes"; envName: string; serverDefault: number; webValue: number | null; effective: number; recommended: number; maximum: number };
type LimitsView = { memoryBytes: number; memorySource: "container" | "host"; items: LimitItem[]; updatedBy: string | null; updatedAt: string | null };

const MB = 1024 * 1024;
const megabytes = (value: number) => Math.floor(value / MB);
const sizeText = (bytes: number) => megabytes(bytes) >= 1024 ? `${(bytes / 1024 ** 3).toLocaleString("ko-KR", { maximumFractionDigits: 1 })} GB` : `${megabytes(bytes).toLocaleString("ko-KR")} MB`;
const shown = (item: LimitItem, value: number) => item.unit === "bytes" ? sizeText(value) : `${value.toLocaleString("ko-KR")}개`;
const toInput = (item: LimitItem, value: number | null) => value === null ? "" : String(item.unit === "bytes" ? megabytes(value) : value);

export function ProcessingLimitsPanel() {
  const [view, setView] = useState<LimitsView | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  function load(value: LimitsView) {
    setView(value);
    setDraft(Object.fromEntries(value.items.map(item => [item.key, toInput(item, item.webValue)])));
  }
  useEffect(() => {
    if (previewMode) return;
    const controller = new AbortController();
    void request<LimitsView>("/api/v1/settings/processing-limits", { signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) load(value); })
      .catch(cause => { if (!controller.signal.aborted) setError((cause as Error).message); });
    return () => controller.abort();
  }, []);

  function fromDraft(items: LimitItem[]) {
    return Object.fromEntries(items.map(item => {
      const text = (draft[item.key] ?? "").trim();
      return [item.key, text === "" ? null : Number(text) * (item.unit === "bytes" ? MB : 1)];
    }));
  }
  async function save(body: Record<string, number | null>) {
    setBusy(true); setStatus(""); setError("");
    try {
      load(await request<LimitsView>("/api/v1/settings/processing-limits", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ values: body }) }));
      setStatus("처리 한도를 저장했습니다. 다음 업로드와 분석부터 적용됩니다.");
    } catch (cause) { setError((cause as Error).message); }
    finally { setBusy(false); }
  }

  if (previewMode) return <section className="table-frame"><h2 className="table-title">SBOM 처리 한도</h2><p className="preview-note">샘플 모드에서는 서버 한도를 조회하거나 저장하지 않습니다.</p></section>;
  return <section className="table-frame" aria-label="SBOM 처리 한도">
    <div className="settings-panel-heading"><div><h2 className="table-title">SBOM 처리 한도</h2>
      <p>대형 호스트 SBOM을 등록하려면 한도를 올립니다. 비워 두면 서버 설정값(.env)을 씁니다. 권장 최대값은 이 서버가 쓸 수 있는 메모리의 절반을 한 번에 처리할 SBOM 하나에 배정해 계산합니다.</p></div></div>
    <div className="processing-limits-body">
    {error && <p className="form-message" role="alert">{error}</p>}
    {status && <p className="form-message" role="status">{status}</p>}
    {view && <>
      <p>사용 가능 메모리 {sizeText(view.memoryBytes)} ({view.memorySource === "container" ? "컨테이너 제한" : "서버 전체 메모리"}) 기준 · 실측 Ubuntu 호스트(구성요소 155,591개, 의존 참조 1,879만 개)는 품질 평가에 약 2.3 GB를 사용했습니다.{view.updatedBy && ` · 최근 변경 ${view.updatedBy}`}</p>
      <form onSubmit={(event: FormEvent<HTMLFormElement>) => { event.preventDefault(); void save(fromDraft(view.items)); }}>
        <div className="table-scroll"><table><thead><tr><th>항목</th><th>현재 적용</th><th>서버 설정값</th><th>권장 최대값</th><th>웹 설정값</th></tr></thead><tbody>
          {view.items.map(item => <tr key={item.key}>
            <td>{item.label}<small className="workflow-id mono">{item.envName}</small></td>
            <td>{shown(item, item.effective)}</td>
            <td>{shown(item, item.serverDefault)}</td>
            <td>{shown(item, item.recommended)}{item.serverDefault > item.recommended && <small className="workflow-id">서버 설정값이 권장보다 큽니다</small>}</td>
            <td><span className="limit-input"><input aria-label={`${item.label} 웹 설정값`} type="number" min={1} max={item.unit === "bytes" ? megabytes(item.maximum) : item.maximum} step={1} value={draft[item.key] ?? ""} disabled={busy}
              placeholder="서버 설정값 사용" onChange={event => setDraft(current => ({ ...current, [item.key]: event.target.value }))} /><small>{item.unit === "bytes" ? "MB" : "개"}</small></span></td>
          </tr>)}
        </tbody></table></div>
        <p className="muted">한도를 올리면 업로드 검증과 분석에 필요한 메모리·시간도 늘어납니다. 큰 SBOM 여러 개를 동시에 올리면 권장값으로도 메모리가 부족할 수 있습니다. 권장 최대값보다 높게 쓰려면 서버의 .env 값을 올리세요.</p>
        <div className="button-row">
          <button type="button" className="secondary" disabled={busy} onClick={() => setDraft(Object.fromEntries(view.items.map(item => [item.key, toInput(item, item.recommended)])))}>권장 최대값으로 채우기</button>
          <button type="button" className="secondary" disabled={busy} onClick={() => void save(Object.fromEntries(view.items.map(item => [item.key, null])))}>서버 설정값으로 되돌리기</button>
          <button className="primary" disabled={busy}>{busy ? "저장 중…" : "처리 한도 저장"}</button>
        </div>
      </form>
    </>}
    </div>
  </section>;
}
