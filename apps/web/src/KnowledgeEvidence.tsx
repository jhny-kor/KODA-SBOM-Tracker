import { Fragment, useEffect, useState, type ReactNode } from "react";
import { request } from "./api";
import { buildWarnings, formatSeoulDateTime, sourceDate, sourceName } from "./format";

type Origin = { record: string; place: string; rule: string | null };
type Statement = Origin & { kind: "status" | "fixed" | "informational"; text: string; full: string | null; product: string | null; mark: string; gone: boolean; own: boolean; sameName: boolean };
type LinkRow = { url: string; href: string | null; said: string[]; kinds: ("help" | "exploit")[]; notes: string[] };
type Verdict = { result: "affected" | "unaffected" | "unknown" | null; headline: string; product: string; version: string; unused: number; unusedBy: string[]; notes: string[]; sameName: [kisa: string[], others: string[]]; fixed: string[] };
export type Build = { id: string; builtAt: string; ageDays: number; old: boolean; stale: string[]; clockBehind: boolean };
export type Evidence = {
  state: "found"; asked: string; id: string; build: Build; kind: "vulnerability" | "advisory" | "weakness" | "attack_pattern"; covers: { describes: string[]; mentions: string[] }; attackPatterns: string[]; title: string | null; otherIds: string[]; quarantined: boolean; withdrawn: string[]; replacedBy: string[]; tags: string[];
  verdict: Verdict | null; component?: boolean; otherFixed: number; kisaFixed: string[];
  notices: { id: string; posted: string; title: string; url: string; href: string | null; notes: string[]; versions: string[] }[];
  severity: string | null; assessments: (Origin & { kind: string; text: string })[]; weaknesses: string[];
  statements: { who: string; source: string; kisa: boolean; rows: Statement[] }[]; links: LinkRow[]; issues: string[];
  sources: { id: string; publisher: string; license: string; dataDate: string; stale: boolean }[];
};
type NoData = { state: "empty" } | { state: "unavailable" };
type Answer = Evidence | { state: "missing"; id: string; build: Build } | NoData;

const colors = { affected: "critical", unaffected: "low", unknown: "unknown" };
const WEEK = 7 * 86_400_000;

/** Long lists start short and say how much is left out. The button stays, so that the keyboard focus does too. */
export function Rows<T>({ items, limit = 20, render }: { items: T[]; limit?: number; render: (item: T) => ReactNode }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, limit);
  return <>
    {!!shown.length && <ul>{shown.map((item, index) => <li key={index}>{render(item)}</li>)}</ul>}
    {items.length > limit && <button type="button" className="secondary compact" aria-expanded={all} onClick={() => setAll(!all)}>{all ? `처음 ${limit}건만 보기` : `나머지 ${(items.length - limit).toLocaleString()}건 보기`}</button>}
  </>;
}

/** Only an address the server found safe is a link; every other one stays text. Nothing is fetched until the user opens it. */
export function Address({ url, href }: { url: string; href: string | null }) {
  return href && /^https?:\/\//i.test(href) ? <a href={href} target="_blank" rel="noopener noreferrer">{url}</a> : <span>{url}</span>;
}

function From({ origin }: { origin: Origin }) {
  return <small>{origin.record} {origin.place}{origin.rule && ` · 규칙 ${origin.rule}`}</small>;
}

function StatementRow({ row }: { row: Statement }) {
  return <>
    {row.product && <><span className="mono">{row.product}</span>: </>}{row.kind === "fixed" && "해결 버전 "}{row.kind === "informational" && "알림 "}{row.text}
    {row.mark && ` ${row.mark}`}{row.sameName && " [이름이 같은 진술, 판정에 쓰지 않음]"} <From origin={row} />
    {row.full && <details><summary>줄이지 않은 범위 보기</summary>{row.full}</details>}
  </>;
}

function Statements({ group, sources, component }: { group: Evidence["statements"][number]; sources: Evidence["sources"]; component: boolean }) {
  const source = sources.find(item => item.id === group.source);
  // What KISA wrote is never shortened.
  const near = component && !group.kisa ? group.rows.filter(row => row.own || row.sameName) : [];
  const rest = near.length ? group.rows.filter(row => !near.includes(row)) : group.rows;
  const list = <Rows items={rest} limit={group.kisa ? Infinity : 20} render={row => <StatementRow row={row} />} />;
  return <section aria-label={`${group.who} 진술`}>
    <h6>{group.who} <small>{source && `${sourceName(source.id) === group.who ? "" : `${sourceName(source.id)} `}기준일 ${sourceDate(source.dataDate)}${source.stale ? " · 오래됨" : ""}`}</small></h6>
    {!!near.length && <Rows items={near} render={row => <StatementRow row={row} />} />}
    {!!rest.length && (component && !group.kisa ? <details><summary>다른 제품에 대한 내용 {rest.length.toLocaleString()}줄</summary>{list}</details> : list)}
  </section>;
}

function Links({ title, note, rows, open }: { title: string; note?: string; rows: LinkRow[]; open?: boolean }) {
  if (!rows.length) return null;
  return <details open={open}><summary>{title} ({rows.length.toLocaleString()})</summary>
    {note && <p className="muted">{note}</p>}
    <Rows items={rows} render={row => <>
      <Address url={row.url} href={row.href} />{row.notes.map(text => ` [${text}]`)}{row.kinds.includes("exploit") && " [공격 코드·정보로 표시됨]"} <small>{row.said.join(", ")}</small>
    </>} />
  </details>;
}

export function NoKnowledge({ state }: NoData) {
  return state === "empty" ? <p>지식 자료 없음 · 출처별 근거를 보려면 관리자가 지식 자료를 올려야 합니다. 취약점 점검은 그대로 동작합니다.</p>
    : <p role="alert">지식 자료를 읽지 못했습니다. 관리자에게 지식 자료 상태를 확인해 달라고 요청하세요. 취약점 점검은 그대로 동작합니다.</p>;
}

function Warnings({ evidence, detectionDate }: { evidence: Evidence; detectionDate?: string | null }) {
  const { build } = evidence;
  const gap = detectionDate ? Math.abs(Date.parse(build.builtAt) - Date.parse(detectionDate)) : 0; // NaN is never more than a week
  const lines = [
    ...buildWarnings(build),
    gap > WEEK && `탐지 자료(기준일 ${sourceDate(detectionDate!)})와 지식 자료(${formatSeoulDateTime(build.builtAt)}에 만듦)의 날짜가 7일 넘게 다릅니다.`,
    evidence.quarantined && "해석 격리됨: 이 취약점의 자료 가운데 읽지 못한 것이 있습니다. 아래 확인할 점을 보세요.",
    evidence.id !== evidence.asked && `지식 자료에 ${evidence.asked}이(가) 없어, 탐지 결과가 같은 취약점이라고 적은 ${evidence.id}의 자료를 보여 줍니다.`,
    ...evidence.withdrawn,
    evidence.replacedBy.length > 0 && `대신 쓸 번호: ${evidence.replacedBy.join(", ")}`,
  ].filter((line): line is string => Boolean(line));
  return lines.length ? <ul className="knowledge-evidence-warnings" aria-label="주의">{lines.map(line => <li key={line}>{line}</li>)}</ul> : null;
}

function Sources({ evidence: { build, sources } }: { evidence: Evidence }) {
  return <details><summary>자료의 출처와 이용조건</summary>
    <p>지식 자료 {build.id}, {formatSeoulDateTime(build.builtAt)}에 만듦. 규칙 이름이 붙은 줄은 원문을 KODA가 정한 규칙으로 풀어 적은 값입니다.</p>
    <Rows items={sources} limit={Infinity} render={source => <>{source.publisher} ({sourceName(source.id)}) · 기준일 {sourceDate(source.dataDate)}{source.stale && " · 오래됨"} · {source.license}</>} />
    {sources.some(source => source.id === "nvd") && <p lang="en">This product uses the NVD API but is not endorsed or certified by the NVD.</p>}
  </details>;
}

/** An entry of the CWE or CAPEC list. It is about a kind of weakness, not about products. */
function ListEntry({ evidence }: { evidence: Evidence }) {
  return <>
    <p>{evidence.title}</p>
    <p className="muted">{evidence.kind === "weakness" ? "약점(CWE)" : "공격 패턴(CAPEC)"} 목록의 항목입니다. 이 항목이 붙은 취약점의 목록은 여기에 없습니다.</p>
    {evidence.attackPatterns.length > 0 && <p>공격 패턴: {evidence.attackPatterns.join(", ")}</p>}
    <Sources evidence={evidence} />
  </>;
}

/** The numbers an advisory is about. In the search each one starts the next search. */
function Covered({ title, numbers, all, onSearch }: { title: string; numbers: string[]; all: boolean; onSearch?: (number: string) => void }) {
  return numbers.length > 0 && <><dt>{title}</dt><dd className="knowledge-evidence-numbers"><Rows items={numbers} limit={all ? Infinity : 20}
    render={number => onSearch ? <button type="button" className="cve-text-link" onClick={() => onSearch(number)}>{number}</button> : number} /></dd></>;
}

function Found({ evidence, detectionDate, description, onSearch }: { evidence: Evidence; detectionDate?: string | null; description?: string; onSearch?: (number: string) => void }) {
  const { verdict, links, covers } = evidence;
  const advisory = evidence.kind === "advisory", notice = evidence.id.startsWith("KISA-");
  const subject = notice ? "공지" : advisory ? "권고" : "취약점";
  const others = evidence.otherFixed ? `${verdict ? "다른 제품의 " : ""}해결 버전 ${evidence.otherFixed.toLocaleString()}건은 아래 출처별 진술에 있음` : "";
  return <>
    {evidence.title && <p>{evidence.title}</p>}
    <Warnings evidence={evidence} detectionDate={detectionDate} />
    <dl>
      {verdict && <><dt>이 구성요소의 판정</dt><dd>
        {verdict.result === "affected" || verdict.result === "unaffected" ? <span className={`severity-pill ${colors[verdict.result]}`}>{verdict.headline}</span> : verdict.headline}
        {verdict.unused > 0 && ` · 판정에 쓰지 않은 제품 진술 ${verdict.unused.toLocaleString()}개(${verdict.unusedBy.join(", ")})`}
        {verdict.notes.map(note => <small key={note}>{note}</small>)}
        {verdict.sameName.some(lines => lines.length) && <div role="group" aria-label="이름이 같은 진술"><small>이름이 같은 진술(판정에 쓰지 않음)</small>
          <Rows items={verdict.sameName[0]} limit={Infinity} render={text => text} /><Rows items={verdict.sameName[1]} limit={5} render={text => text} /></div>}
        <small>{verdict.product}{verdict.version && ` ${verdict.version}`} · 참고용 판정이며 탐지 결과와 건수를 바꾸지 않습니다.</small>
      </dd></>}
      {evidence.component === false && <><dt>이 구성요소의 판정</dt><dd>쓸 수 있는 PURL이 없는 구성요소라 판정하지 않음</dd></>}
      <Covered title="다루는 취약점" numbers={covers.describes} all={notice} onSearch={onSearch} />
      <Covered title="언급한 취약점" numbers={covers.mentions} all={notice} onSearch={onSearch} />
      {notice && !covers.describes.length && !covers.mentions.length && <><dt>다루는 취약점</dt><dd>CVE 번호가 적히지 않은 공지</dd></>}
      {!notice && <><dt>해결 버전</dt><dd>{verdict?.fixed.length ? verdict.fixed.join(", ")
        : [verdict ? "이 구성요소의 해결 버전을 적은 출처 없음" : !others && "해결 버전을 적은 출처 없음", others].filter(Boolean).join(" · ")}</dd></>}
      {!!(evidence.kisaFixed.length || evidence.notices.length) && <><dt>KISA 제안 버전</dt><dd>{evidence.kisaFixed.length
        ? <ul>{evidence.kisaFixed.map(text => <li key={text}>{text}</li>)}</ul>
        : `이 ${subject}의 것으로 읽은 해결 버전 없음 · 아래 KISA 공지${evidence.notices.some(notice => notice.versions.length) ? "의 버전과" : ""} 원문에서 확인`}</dd></>}
      {(!advisory || evidence.assessments.length > 0) && <><dt>심각도</dt><dd>{evidence.severity || "CNA·ADP·NVD가 적은 점수 없음"}
        {evidence.assessments.length > 0 && <details><summary>출처별 평가 모두 보기 ({evidence.assessments.length})</summary><Rows items={evidence.assessments} render={row => <>{row.text} <From origin={row} /></>} /></details>}</dd></>}
      {[["실제 악용", "exploit_catalog"], ["악용 예측", "epss"]].map(([title, kind]) => {
        const items = evidence.assessments.filter(item => item.kind === kind);
        return items.length > 0 && <Fragment key={kind}><dt>{title}</dt><dd>{items.map(item => item.text).join(", ")}</dd></Fragment>;
      })}
      {!!evidence.notices.length && <><dt>{notice ? "공지 원문" : "관련 KISA 공지"}</dt><dd><ul>{evidence.notices.map(notice => <li key={notice.id}>
        {notice.posted} {notice.title} <Address url={notice.url} href={notice.href} />{!!notice.notes.length && ` [${notice.notes.join(", ")}]`} <small>{notice.id}</small>
        {!!notice.versions.length && <details open><summary>이 공지가 어느 CVE의 것인지 적지 않은 버전 {notice.versions.length}건</summary><Rows items={notice.versions} limit={Infinity} render={text => text} /></details>}</li>)}</ul></dd></>}
      {!!evidence.otherIds.length && <><dt>다른 번호</dt><dd>{evidence.otherIds.join(", ")}</dd></>}
      {!!evidence.weaknesses.length && <><dt>약점</dt><dd>{evidence.weaknesses.join(", ")}</dd></>}
      {!!evidence.tags.length && <><dt>표시</dt><dd>{evidence.tags.join(", ")}</dd></>}
      {description && <><dt>설명</dt><dd>{description} <small>NVD(탐지 자료, 기준일 {detectionDate ? sourceDate(detectionDate) : "확인 안 됨"})</small></dd></>}
    </dl>
    {!!evidence.issues.length && <><h5>확인할 점</h5><Rows items={evidence.issues} limit={Infinity} render={text => text} /></>}
    <h5>출처별 진술</h5>
    {!evidence.statements.some(group => group.rows.some(row => !row.gone)) && <p>{notice ? "이 공지에서 제품 상태로 읽은 칸이 없습니다. 원문에서 확인하세요." : `철회되지 않은 자료에서 이 ${subject}의 제품 상태를 찾지 못했습니다.`} 영향이 없다는 뜻은 아닙니다.</p>}
    {evidence.statements.map(group => <Statements key={`${group.who}/${group.source}`} group={group} sources={evidence.sources} component={!!verdict} />)}
    <Links title="패치·권고 링크" open={!verdict?.fixed.length} rows={links.filter(row => row.kinds.includes("help"))} />
    <Links title="공격 코드·정보로 표시된 링크" note="출처가 붙인 표시입니다. 공격 코드가 있다고 확인한 것이 아니며, 실제 악용(KEV)과 다른 사실입니다."
      rows={links.filter(row => row.kinds.includes("exploit"))} />
    <Links title="그 밖의 링크" rows={links.filter(row => !row.kinds.length)} />
    <Sources evidence={evidence} />
  </>;
}

export function KnowledgeEvidence({ id, name, path, detectionDate, description, onSearch }: { id: string; name: string; path: string; detectionDate?: string | null; description?: string; onSearch?: (number: string) => void }) {
  const [answer, setAnswer] = useState<Answer>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    void request<Answer>(path, { signal: controller.signal }).then(setAnswer).catch((problem: unknown) => {
      if (!controller.signal.aborted) setError(problem instanceof Error ? problem.message : "출처별 근거를 조회하지 못했습니다.");
    });
    return () => controller.abort();
  }, [path]);
  return <section id={id} aria-label={`${name} 출처별 근거`} className="finding-compatibility knowledge-evidence">
    <h4>{name} 출처별 근거</h4>
    {error ? <p role="alert">{error}</p>
      : !answer ? <p role="status">지식 자료에서 근거를 찾고 있습니다. 자료가 바뀐 뒤 처음에는 파일을 확인하느라 오래 걸릴 수 있습니다.</p>
      : answer.state === "empty" || answer.state === "unavailable" ? <NoKnowledge state={answer.state} />
      : answer.state === "missing" ? <p>지식 자료({formatSeoulDateTime(answer.build.builtAt)}에 만듦)에 이 번호({answer.id})가 없습니다. 영향이 없다는 뜻은 아닙니다.</p>
      : answer.kind === "weakness" || answer.kind === "attack_pattern" ? <ListEntry evidence={answer} />
      : <Found evidence={answer} detectionDate={detectionDate} description={description} onSearch={onSearch} />}
  </section>;
}
