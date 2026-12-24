import { Fragment, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { request } from "./api";
import { DetailPagination } from "./DetailPagination";
import { buildWarnings, formatSeoulDateTime, sourceName } from "./format";
import { Icon } from "./icons";
import { Address, KnowledgeEvidence, NoKnowledge, Rows, type Build } from "./KnowledgeEvidence";
import "./cve-search.css";

type Notice = { id: string; posted: string; title: string; url: string; href: string | null; notes: string[] };
type Judged = {
  id: string; title: string | null; result: "affected" | "unaffected" | "unknown" | null; headline: string; unused: number; unusedBy: string[]; notes: string[];
  sameName: [kisa: string[], others: string[]]; ranges: string[]; fixed: string[]; kisaFixed: string[]; notices: Notice[];
};
type Said = { id: string; title: string | null; lines: [kisa: string[], others: string[]]; notices: Notice[]; unread: boolean };
type Content = { rows: Said[] | null; total: number; notices: Notice[]; product: { id: string; name: string; reviewed: boolean; ids: string[] } | null };
type LeftOut = { name: string; sameNameRecords: number; quarantinedRecords: number };
type Found = { state: "found"; build: Build; input: string } & (
  | { kind: "id"; id: string }
  | LeftOut & { kind: "package"; purl: string; product: string; version: string; notes: string[]; byVerdict: boolean; counts: Partial<Record<"affected" | "unknown" | "unaffected" | "none", number>>; total: number; rows: Judged[] }
  | Content & LeftOut & { kind: "product"; productId: string; versionIgnored: boolean }
  | Content & { kind: "name"; exact: string | null; linked: { id: string; names: string[] }[]; linkedMore: number; named: { text: string; records: number }[]; namedMore: number; picks: [name: string, vendor: string][] }
);
type Answer = Found | { state: "empty" } | { state: "unavailable" };
type Query = { q: string; vendor?: string; page: number };
type Search = (q: string, vendor?: string) => void;

const HOW = { id: "번호로 찾음", package: "패키지로 찾음", product: "제품으로 찾음", name: "이름으로 찾음" };
const VERDICT = { affected: "영향", unknown: "알 수 없음", unaffected: "영향 없음", none: "판정 없음(이유는 줄마다)" };
const COLOR = { affected: "critical", unaffected: "low" };
const count = (value: number) => value.toLocaleString();

function Notes({ notice }: { notice: Notice }) {
  return <>{notice.notes.length > 0 && ` [${notice.notes.join(", ")}]`}</>;
}

function NoticeLinks({ notices }: { notices: Notice[] }) {
  return <Rows items={notices} limit={Infinity} render={notice => <>공지 {notice.posted} {notice.title} <Address url="원문" href={notice.href} /><Notes notice={notice} /></>} />;
}

/** A table whose rows open the evidence below them. ``byTitle``: the title is what the reader looks for, the number stands below it. */
function Table({ label, heads, rows, purl, byTitle = false, onSearch }: { label: string; heads: string[]; rows: { id: string; title: string | null; cells: ReactNode[] }[]; purl?: string; byTitle?: boolean; onSearch: Search }) {
  const [open, setOpen] = useState("");
  return <div className="table-scroll" role="region" aria-label={`${label} 가로 스크롤`} tabIndex={0}><table className="knowledge-search-table" aria-label={label}>
    <thead><tr>{heads.map(head => <th key={head}>{head}</th>)}</tr></thead>
    <tbody>{rows.map(row => <Fragment key={row.id}>
      <tr className={open === row.id ? "selected" : ""}>
        <td><button type="button" className="cve-text-link" aria-expanded={open === row.id} onClick={() => setOpen(open === row.id ? "" : row.id)}>{byTitle && row.title || row.id}</button>{row.title && <small>{byTitle ? row.id : row.title}</small>}</td>
        {row.cells.map((cell, index) => <td key={index}>{cell}</td>)}
      </tr>
      {open === row.id && <tr><td colSpan={heads.length}><KnowledgeEvidence id="knowledge-search-evidence" name={row.id} onSearch={onSearch}
        path={`/api/v1/vulnerability-evidence/${encodeURIComponent(row.id)}${purl ? `?${new URLSearchParams({ purl })}` : ""}`} /></td></tr>}
    </Fragment>)}</tbody>
  </table></div>;
}

const judgedCells = (row: Judged) => [
  <>
    {row.result === "affected" || row.result === "unaffected" ? <span className={`severity-pill ${COLOR[row.result]}`}>{row.headline}</span> : row.headline}
    {row.unused > 0 && <small>판정에 쓰지 않은 제품 진술 {count(row.unused)}개({row.unusedBy.join(", ")})</small>}
    {row.notes.map(note => <small key={note}>{note}</small>)}
    <Rows items={row.ranges} limit={5} render={text => text} />
    {row.sameName[0].length > 0 && <><small>이름이 같은 KISA 진술(판정에 쓰지 않음)</small><Rows items={row.sameName[0]} limit={Infinity} render={text => text} /></>}
    {row.sameName[1].length > 0 && <details><summary>이름이 같은 진술 {count(row.sameName[1].length)}개(판정에 쓰지 않음)</summary><Rows items={row.sameName[1]} limit={Infinity} render={text => text} /></details>}
  </>,
  row.fixed.length ? <Rows items={row.fixed} limit={5} render={text => text} /> : "이 패키지의 해결 버전을 적은 출처 없음",
  row.kisaFixed.length || row.notices.length ? <>
    <Rows items={row.kisaFixed} limit={Infinity} render={text => text} />
    {!row.kisaFixed.length && <small>이 취약점의 것으로 읽은 해결 버전 없음 · 공지 원문에서 확인</small>}
    <NoticeLinks notices={row.notices} />
  </> : "공지 없음",
];

const saidCells = (row: Said) => [
  <><Rows items={row.lines[0]} limit={Infinity} render={text => text} /><Rows items={row.lines[1]} limit={5} render={text => text} />
    {row.unread && <small>이 이름에 영향·해결 버전으로 읽은 칸이 없음(영향이 없다는 뜻은 아님) · 공지 원문에서 확인</small>}
    {!row.unread && !row.lines.flat().length && <small>이 공지에서 읽은 버전은 CVE 줄에 있음</small>}</>,
  row.notices.length ? <NoticeLinks notices={row.notices} /> : "공지 없음",
];

/** The notices are many and all of them must be reachable, so they come in pages and not cut. */
function Notices({ notices, whose, onSearch }: { notices: Notice[]; whose: string; onSearch: Search }) {
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(25);
  if (!notices.length) return null;
  return <section aria-label="KISA 공지 검색 결과">
    <h3 className="cve-results-title">제목이나 제품 표에 {whose} 있는 KISA 공지 ({count(notices.length)}건)</h3>
    <p className="cve-source-note">글자로 찾은 것이라 이 제품의 공지라고 정한 것은 아닙니다. CVE가 적히지 않은 공지도 나옵니다. 공지 본문이나 해석하지 못한 표에만 있는 이름은 찾지 못합니다.</p>
    <Table key={page} byTitle label="KISA 공지 목록" heads={["공지", "게시일", "원문"]} onSearch={onSearch}
      rows={notices.slice((page - 1) * size, page * size).map(notice => ({ id: notice.id, title: notice.title, cells: [notice.posted, <><Address url={notice.url} href={notice.href} /><Notes notice={notice} /></>] }))} />
    <DetailPagination level="list" label="KISA 공지" total={notices.length} page={page} pageSize={size} onPage={setPage} onPageSize={value => { setSize(value); setPage(1); }} />
  </section>;
}

function Names({ found, onSearch }: { found: Extract<Found, { kind: "name" }>; onSearch: Search }) {
  const table = found.linked.filter(item => item.id.startsWith("product:")), linked = found.linked.filter(item => !table.includes(item));
  const pick = (item: { id: string; names: string[] }) => <><button type="button" className="cve-text-link" onClick={() => onSearch(item.id)}>{item.id}</button> <small>{item.names.join(", ")}</small></>;
  const more = (rest: number) => rest > 0 && <p className="cve-review">맞는 이름이 {count(rest)}개 더 있습니다. 이름을 더 길게 적어 찾으세요.</p>;
  const names = found.linked.length + found.named.length;
  if (!names || (names === 1 && found.exact)) return null; // the only name is the one shown above
  return <section aria-label="맞는 제품 이름" className="knowledge-search-names">
    <h3 className="cve-results-title">맞는 제품 이름</h3>
    <p className="cve-source-note">이름을 누르면 그 제품의 취약점과 공지를 보여 줍니다.</p>
    {table.length > 0 && <><h4>KODA 대응표에 있는 제품</h4><Rows items={table} render={pick} /></>}
    {linked.length > 0 && <><h4>식별자가 있는 제품</h4><Rows items={linked} limit={10} render={pick} />{more(found.linkedMore)}</>}
    {found.named.length > 0 && <><h4>출처가 이름만 적은 제품</h4><Rows items={found.named.map((item, index) => ({ ...item, pick: found.picks[index] }))} limit={10}
      render={item => <><button type="button" className="cve-text-link" onClick={() => onSearch(...item.pick)}>{item.text}</button> <small>자료 {count(item.records)}건</small></>} />{more(found.namedMore)}</>}
  </section>;
}

function LeftOutNotes({ found, onSearch }: { found: LeftOut; onSearch: Search }) {
  return <>
    {found.quarantinedRecords > 0 && <p className="cve-source-note">해석하지 못해 격리한 자료 {count(found.quarantinedRecords)}건은 어느 제품의 것인지 알 수 없어 여기에 없습니다.</p>}
    {found.sameNameRecords > 0 && <p className="cve-source-note">이름만 같은 제품이 나오는 자료가 {count(found.sameNameRecords)}건 있습니다. 아래 목록에 없을 수 있습니다. <button type="button" className="cve-text-link" onClick={() => onSearch(found.name, undefined)}>‘{found.name}’ 이름으로 찾기</button></p>}
  </>;
}

function Result({ found, query, size, busy, onPage, onSize, onSearch }: { found: Found; query: Query; size: number; busy: boolean; onPage: (page: number) => void; onSize: (size: number) => void; onSearch: Search }) {
  if (found.kind === "id") return <KnowledgeEvidence key={found.id} id="knowledge-search-evidence" name={found.id} path={`/api/v1/vulnerability-evidence/${encodeURIComponent(found.id)}`} onSearch={onSearch} />;
  const pages = found.total > 0 && <DetailPagination level="list" label="취약점" total={found.total} page={query.page} pageSize={size} busy={busy} onPage={onPage} onPageSize={onSize} />;
  if (found.kind === "package") return <>
    <p>{found.product} · 버전 {found.version || "없음"}</p>
    {found.notes.map(note => <p key={note} className="cve-review">{note}</p>)}
    <LeftOutNotes found={found} onSearch={onSearch} />
    <h3 className="cve-results-title">취약점 ({count(found.total)}건)</h3>
    {found.total === 0 ? <p>이 패키지에 대한 주장이 이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.</p> : <>
      {found.byVerdict ? Object.keys(found.counts).length > 0 && <p>{(["affected", "unknown", "unaffected", "none"] as const).filter(key => found.counts[key]).map(key => `${VERDICT[key]} ${count(found.counts[key]!)}건`).join(" · ")}</p>
        : <p className="cve-review">취약점이 많아 판정별로 모으지 않고 새 번호부터 보여 줍니다. 판정은 줄마다 있습니다.</p>}
      <Table key={query.page} label="패키지의 취약점" heads={["취약점", "판정", "해결 버전", "KISA"]} purl={found.purl} onSearch={onSearch} rows={found.rows.map(row => ({ id: row.id, title: row.title, cells: judgedCells(row) }))} />{pages}
    </>}
    <p className="cve-source-note">참고용 판정이며 점검 결과와 건수를 바꾸지 않습니다.</p>
  </>;
  const { product, rows } = found;
  const nothing = !rows && !found.notices.length && (found.kind === "product" || !found.linked.length && !found.named.length);
  return <>
    {found.kind === "product" && <><p>{found.productId}{found.versionIgnored && " · 입력에 적힌 버전은 보지 않습니다."}</p>
      {!rows && !nothing && <p>이 제품 ID는 이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.</p>}<LeftOutNotes found={found} onSearch={onSearch} /></>}
    {nothing && <p>이 자료에 없습니다. 영향이 없다는 뜻은 아닙니다.</p>}
    {product && <p>{product.name}({product.id}): KODA 대응표로 모은 자료, {product.reviewed ? "사람이 검토함" : "사람이 검토하기 전"}{product.ids.length > 0 && ` · 같은 제품으로 본 식별자 ${product.ids.join(", ")}`}</p>}
    {rows && <section aria-label="제품의 취약점">
      <h3 className="cve-results-title">{found.kind === "name" ? `${found.exact}의 ` : ""}취약점과 권고 ({count(found.total)}건)</h3>
      {found.total === 0 ? <p>이 제품에 대한 주장이 없습니다. 영향이 없다는 뜻은 아닙니다.</p> : <>
        <Table key={query.page} label="제품의 취약점" heads={["취약점·공지", "출처가 적은 내용", "관련 KISA 공지"]} onSearch={onSearch} rows={rows.map(row => ({ id: row.id, title: row.title, cells: saidCells(row) }))} />{pages}
      </>}
    </section>}
    {found.kind === "name" && <Names found={found} onSearch={onSearch} />}
    <Notices notices={found.notices} whose={found.kind === "name" && !product ? "이 글자가" : "이 제품의 이름이"} onSearch={onSearch} />
  </>;
}

export default function KnowledgeSearchPanel() {
  const [draft, setDraft] = useState("");
  const [trail, setTrail] = useState<Query[]>([]); // the searches so far, the last one is on screen
  const [size, setSize] = useState(25);
  const [reload, setReload] = useState(0);
  const [state, setState] = useState<{ key: string; about: string; answer?: Answer; error?: string }>({ key: "", about: "" });
  const query = trail[trail.length - 1];
  const about = query ? JSON.stringify([query.q, query.vendor]) : "";
  const key = query ? JSON.stringify([query, size, reload]) : "";
  const busy = state.key !== key;
  const { answer, error } = state.about === about ? state : {}; // another page of the same search leaves the last one on screen until it is here

  useEffect(() => {
    if (!key) return;
    const [{ q, vendor, page }, wanted] = JSON.parse(key) as [Query, number];
    const about = JSON.stringify([q, vendor]);
    const controller = new AbortController();
    const params = new URLSearchParams({ q, page: String(page), size: String(wanted), ...(vendor === undefined ? {} : { vendor }) });
    void request<Answer>(`/api/v1/knowledge-search?${params}`, { signal: controller.signal }).then(value => setState({ key, about, answer: value })).catch((problem: unknown) => {
      if (!controller.signal.aborted) setState({ key, about, error: problem instanceof Error ? problem.message : "지식 자료에서 찾지 못했습니다." });
    });
    return () => controller.abort();
  }, [key]);

  const search: Search = (q, vendor) => { setDraft(q); setTrail(current => [...current, { q, vendor, page: 1 }]); };
  const turn = (page: number) => setTrail(current => [...current.slice(0, -1), { ...current[current.length - 1], page }]);
  function submit(event: FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (text === query?.q && query.vendor === undefined) setReload(value => value + 1); // asks again, as after an error
    else if (text) search(text);
  }
  function back() {
    setDraft(trail[trail.length - 2].q);
    setTrail(trail.slice(0, -1));
  }
  return <section className="cve-search-panel knowledge-search" aria-label="통합 검색">
    <div className="cve-section-heading"><div><h2>통합 검색</h2><p>CVE, GitHub, KISA, 배포판 등 모든 출처의 자료를 번호, 패키지, 제품 이름으로 찾습니다. 국산 제품과 CVE가 적히지 않은 KISA 공지도 나옵니다.</p></div></div>
    <form className="cve-search-form knowledge-search-form" role="search" onSubmit={submit}>
      <label>번호·패키지·제품 이름<input aria-label="통합 검색어" value={draft} maxLength={512} placeholder="예: CVE-2021-44228, 한컴, pkg:npm/lodash@4.17.20" onChange={event => setDraft(event.target.value)} /></label>
      <button className="primary" type="submit" disabled={!draft.trim()}><Icon name="search" />검색</button>
      {trail.length > 1 && <button className="secondary" type="button" onClick={back}>이전 검색</button>}
    </form>
    {!query && <ul className="cve-source-note">
      <li>번호: CVE, GHSA, KISA 공지, DSA, GO, RUSTSEC, CWE, CAPEC</li>
      <li>패키지: 구성요소의 PURL. 버전까지 적으면 그 버전의 영향 여부를 출처와 함께 보여 줍니다.</li>
      <li>제품: 제품 이름의 일부나 CPE(cpe:2.3:…)</li>
    </ul>}
    {error && !busy && <div role="alert" className="cve-error"><p>{error}</p><button type="button" className="secondary" onClick={() => setReload(value => value + 1)}>다시 조회</button></div>}
    {query && busy && answer?.state !== "found" && <p role="status" className="cve-notice">지식 자료에서 찾고 있습니다. 자료가 바뀐 뒤 처음에는 파일을 확인하느라 오래 걸릴 수 있습니다.</p>}
    {answer && answer.state !== "found" && <NoKnowledge state={answer.state} />}
    {answer?.state === "found" && <>
      <p className="cve-source-note">‘{answer.input}’ {HOW[answer.kind]} · 지식 자료 {formatSeoulDateTime(answer.build.builtAt)}에 만듦</p>
      {buildWarnings(answer.build).map(line => <p key={line} className="cve-review">{line}</p>)}
      {answer.build.stale.length > 0 && <p className="cve-review">오래된 출처: {answer.build.stale.map(sourceName).join(", ")}. 정한 기간이 지나 최근에 나온 내용이 빠져 있을 수 있습니다.</p>}
      <div aria-busy={busy}><Result key={`${reload}:${about}`} found={answer} query={query} size={size} busy={busy} onPage={turn} onSize={value => { setSize(value); setTrail(trail.map(item => ({ ...item, page: 1 }))); }} onSearch={search} /></div>
    </>}
  </section>;
}
