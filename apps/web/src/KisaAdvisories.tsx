import { useEffect, useState, type FormEvent } from "react";
import { previewMode, request } from "./api";
import { DetailPagination } from "./DetailPagination";
import { sourceDate } from "./format";
import { Icon } from "./icons";
import { ResizableTable } from "./ResizableTable";
import { ScrollingText } from "./ScrollingText";
import "./cve-search.css";

interface KisaNotice {
  board: string; boardName?: string; nttId: string; title: string; noticeDate: string; url: string | null; cves: string[];
  scores?: { cve: string; cvss: string; severity: string; cwe: string }[]; // the knowledge data does not read them
  notes?: string[]; mentioned?: string[];
  products: { cve: string; product: string; affected: string; fixed: string; note?: string }[];
}
interface KisaPage {
  sources: { id: string; dataDate: string; fetchedAt: string; status: string; recordCount: number }[];
  knowledge?: { state: "found"; count: number; withoutCve: number; dataDate: string; stale: boolean } | { state: "empty" | "unavailable" };
  items: KisaNotice[]; total: number; page: number; size: number;
}

const BOARDS: Record<string, string> = { B0000302: "취약점 정보", B0000133: "보안공지" };
const SOURCE_STATUS: Record<string, string> = { fresh: "최신", stale: "오래됨", future: "기준일 오류", unknown: "기준일 미확인" };
const SAMPLE: KisaNotice[] = [{
  board: "B0000302", boardName: "취약점 정보", nttId: "1", title: "CVE-2026-00001 | 가상 제품 원격 코드 실행", noticeDate: "2026-10-01",
  url: "https://www.boho.or.kr/", cves: ["CVE-2026-00001"], scores: [{ cve: "CVE-2026-00001", cvss: "9.3", severity: "Critical", cwe: "CWE-284" }],
  products: [{ cve: "", product: "sample-json", affected: "1.0.0 이상 ~ 1.4.2 미만", fixed: "1.4.2 이상" }],
}];

async function fetchKisa(q: string, board: string, page: number, size: number): Promise<KisaPage> {
  if (previewMode) {
    const term = q.toLowerCase();
    const items = SAMPLE.filter(item => (!board || item.board === board)
      && [item.title, ...item.cves, ...item.products.map(row => row.product)].join(" ").toLowerCase().includes(term));
    return { sources: [{ id: "kisa-sample", dataDate: "2026-10-29", fetchedAt: "2026-10-29T00:00:00Z", status: "fresh", recordCount: SAMPLE.length }], items: page === 1 ? items : [], total: items.length, page, size };
  }
  const params = new URLSearchParams({ q, board, page: String(page), size: String(size) });
  return request<KisaPage>(`/api/v1/offline-intelligence/kisa?${params}`);
}

export default function KisaAdvisoriesPanel() {
  const [draft, setDraft] = useState({ q: "", board: "" });
  const [query, setQuery] = useState({ q: "", board: "" });
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [reload, setReload] = useState(0);
  const [state, setState] = useState<{ key: string; data: KisaPage | null; error: string }>({ key: "", data: null, error: "" });
  const key = JSON.stringify([query, page, pageSize, reload]);
  const loading = state.key !== key;
  const result = loading ? null : state.data;
  const knowledge = result?.knowledge;
  const hasData = Boolean(result?.sources.length || knowledge?.state === "found");

  useEffect(() => {
    let active = true;
    void fetchKisa(query.q, query.board, page, pageSize)
      .then(data => { if (active) setState({ key, data, error: "" }); })
      .catch(reason => { if (active) setState({ key, data: null, error: reason instanceof Error ? reason.message : "KISA 자료를 조회하지 못했습니다." }); });
    return () => { active = false; };
  }, [query, page, pageSize, key]);

  function submit(event: FormEvent) {
    event.preventDefault(); setPage(1); setQuery({ q: draft.q.trim(), board: draft.board });
  }
  return <section className="cve-search-panel" aria-label="KISA 공지">
    <div className="cve-section-heading"><div><h2>KISA 공지</h2><p>보호나라 취약점 정보·보안공지를 확인합니다. NVD에 등록되지 않은 CVE의 공지도 나옵니다.</p></div>{previewMode && <span className="cve-demo-label">샘플 · 모든 데이터는 가상 예시</span>}</div>
    <form className="cve-search-form kisa-search-form" onSubmit={submit}>
      <label>CVE·제목·제품<input aria-label="KISA 검색어" value={draft.q} maxLength={256} placeholder="CVE-2026-… 또는 제품명" onChange={event => setDraft(value => ({ ...value, q: event.target.value }))}/></label>
      <label>게시판<select aria-label="KISA 게시판" value={draft.board} onChange={event => setDraft(value => ({ ...value, board: event.target.value }))}>
        <option value="">전체</option>{Object.entries(BOARDS).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select></label>
      <button className="primary" type="submit"><Icon name="search"/>검색</button>
      <button className="secondary" type="button" onClick={() => { setDraft({ q: "", board: "" }); setQuery({ q: "", board: "" }); setPage(1); }}>초기화</button>
    </form>
    {result?.sources.map(source => <p key={source.id} className="cve-source-note"><ScrollingText>
      {`${BOARDS[source.id.replace("kisa-", "")] ?? source.id} · 수집일 ${source.dataDate} · CVE 공지 ${source.recordCount.toLocaleString()}건 · ${SOURCE_STATUS[source.status] ?? source.status}`}
    </ScrollingText></p>)}
    {knowledge?.state === "found" && <p className="cve-source-note">지식 자료의 KISA 공지 · 수집일 {sourceDate(knowledge.dataDate)} · {knowledge.count.toLocaleString()}건(CVE가 적히지 않은 {knowledge.withoutCve.toLocaleString()}건 포함) · {knowledge.stale ? "오래됨" : "최신"}</p>}
    {knowledge && knowledge.state !== "found" && <p className="cve-review">{knowledge.state === "empty" ? "지식 자료가 없어" : "지식 자료를 읽지 못해"} CVE가 적히지 않은 KISA 공지는 아래 목록에 없습니다.</p>}
    {loading && <p role="status" className="cve-notice">반입한 KISA 공지를 조회하고 있습니다…</p>}
    {!loading && state.error && <div role="alert" className="cve-error"><strong>KISA 자료 조회 불가</strong><p>{state.error}</p><button type="button" className="secondary" onClick={() => setReload(value => value + 1)}>다시 조회</button></div>}
    {result && !hasData && <p className="cve-notice">KISA 자료가 반입되지 않았습니다. 통합 취약점 자료의 KISA 수집 결과를 확인하세요. 미반입은 KISA 공지 0건을 뜻하지 않습니다.</p>}
    {result && hasData && <>
      <h3 className="cve-results-title">검색 결과 ({result.total.toLocaleString()}건)</h3>
      <div className="table-frame">
        <div className="table-scroll" role="region" aria-label="KISA 공지 가로 스크롤" tabIndex={0}>
          <ResizableTable className="kisa-notice-table data-list-table" aria-label="KISA 공지 목록">
            <thead><tr><th>게시일</th><th>게시판</th><th>CVE</th><th>제목</th><th>제품·영향 버전·해결 버전</th><th>CVSS·심각도</th></tr></thead>
            <tbody>
              {result.items.map(item => <tr key={`${item.board}-${item.nttId}`}>
                <td>{item.noticeDate}</td><td>{item.boardName || BOARDS[item.board]}</td>
                <td>{item.cves.length ? item.cves.map(cve => <ScrollingText key={cve}>{item.mentioned?.includes(cve) ? `${cve} (언급만 함)` : cve}</ScrollingText>) : "적히지 않음"}</td>
                <td>{item.url ? <a href={item.url} target="_blank" rel="noreferrer"><ScrollingText focusable={false}>{item.title}</ScrollingText></a> : <ScrollingText>{item.title}</ScrollingText>}{item.notes?.map(note => <small key={note}>{note}</small>)}</td>
                <td>{item.products.length ? item.products.map((row, index) => <ScrollingText key={index}>
                  {[row.cve, row.product, row.affected && `영향 ${row.affected}`, row.fixed && `해결 ${row.fixed}`, row.note].filter(Boolean).join(" · ")}
                </ScrollingText>) : "원문 확인"}</td>
                <td>{!item.scores ? "원문 확인" : item.scores.length ? item.scores.map((row, index) => <ScrollingText key={index}>{[row.cvss, row.severity].filter(Boolean).join(" ") || "-"}</ScrollingText>) : "-"}</td>
              </tr>)}
              {!result.items.length && <tr><td colSpan={6}>검색 조건에 맞는 KISA 공지가 없습니다.</td></tr>}
            </tbody>
          </ResizableTable>
        </div>
        <DetailPagination level="list" label="KISA 공지" total={result.total} page={page} pageSize={pageSize}
          onPage={setPage} onPageSize={size => { setPageSize(size); setPage(1); }} />
      </div>
    </>}
  </section>;
}
