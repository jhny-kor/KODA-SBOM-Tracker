import type { ComponentSnapshot } from "./types";

const fields: [string, string][] = [
  ["model", "모델"], ["revision", "하드웨어 리비전"], ["parent-id", "상위 장치 ID"],
  ["source", "수집 출처"], ["observed-at", "관측 시각"],
  ["evidence:runningVersion", "실행 버전"], ["evidence:storedVersion", "저장 버전"],
  ["evidence:applicationState", "보고된 적용 상태"], ["evidence:state", "관측 상태"],
  ["evidence:versionFormat", "버전 표기 형식"], ["evidence:rawVersion", "원본 버전값"],
  ["evidence:microcode", "마이크로코드"], ["evidence:virtualization", "가상화 관측"],
  ["evidence:observationScope", "관측 범위"], ["evidence:evidenceSHA256", "수집 증적 SHA-256"],
];

const cryptoFields: [string, string][] = [
  ["evidence:validity", "유효성"], ["evidence:notValidAfter", "만료 시각"], ["evidence:weakness", "취약 판정"],
  ["evidence:quantumSafe", "양자 내성"], ["evidence:signatureAlgorithm", "서명 알고리즘"], ["evidence:publicKey", "공개키"],
  ["evidence:sshKeyType", "SSH 키 유형"], ["evidence:opensshFingerprint", "SSH 지문"], ["evidence:isCA", "CA 인증서"],
  ["evidence:selfSigned", "자체 서명"], ["evidence:trustState", "신뢰 상태"], ["evidence:consumer", "사용 서비스"],
  ["evidence:path", "파일 경로"], ["evidence:configurationPath", "설정 파일"], ["evidence:configurationLine", "설정 줄"],
  ["evidence:directive", "설정 지시자"], ["evidence:configuredValue", "설정값"], ["evidence:observationState", "관측 상태"],
  ["source", "수집 출처"], ["observed-at", "관측 시각"],
];

function assetValues(component: ComponentSnapshot) {
  const values = new Map<string, string>();
  if (Array.isArray(component.properties)) {
    for (const property of component.properties) {
      if (!property || typeof property !== "object") continue;
      const row = property as Record<string, unknown>;
      if (typeof row.name === "string" && row.name.startsWith("koda:asset:") && typeof row.value === "string") values.set(row.name.slice("koda:asset:".length), row.value);
    }
  }
  return values;
}

// CycloneDX cryptoProperties as "certificateProperties.notValidAfter" style rows.
function flatten(value: unknown, path: string, rows: [string, string][]) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [key, child] of Object.entries(value)) flatten(child, path ? `${path}.${key}` : key, rows);
  } else if (value !== undefined && value !== null) {
    rows.push([path, Array.isArray(value) ? value.map(item => typeof item === "object" ? JSON.stringify(item) : String(item)).join(", ") : String(value)]);
  }
  return rows;
}

function CryptoEvidence({ component }: { component: ComponentSnapshot }) {
  const values = assetValues(component);
  const labelled = new Set(cryptoFields.map(([key]) => key));
  const observed = [...cryptoFields.filter(([key]) => values.get(key)),
    ...[...values.keys()].filter(key => key.startsWith("evidence:") && !labelled.has(key)).map(key => [key, key.slice("evidence:".length)])];
  const crypto = component.cryptoProperties ? flatten(component.cryptoProperties, "", []) : [];
  return <details>
    <summary>암호 자산 정보</summary>
    <dl className="asset-evidence">
      {observed.map(([key, label]) => <div key={`e:${key}`}><dt>{label}</dt><dd><code className="wrap">{values.get(key)}</code></dd></div>)}
      {crypto.map(([key, value], index) => <div key={`c:${index}`}><dt>{key}</dt><dd><code className="wrap">{value}</code></dd></div>)}
    </dl>
    {!observed.length && !crypto.length && <p>상세 수집 근거가 제공되지 않았습니다.</p>}
  </details>;
}

export function AssetEvidence({ component }: { component: ComponentSnapshot }) {
  if (component.componentType === "cryptographic-asset") return <CryptoEvidence component={component} />;
  if (!["device", "firmware", "device-driver"].includes(component.componentType || "")) return null;
  const values = assetValues(component);
  const observed = fields.filter(([key]) => values.get(key));
  const versions = [...values].filter(([key]) => /^evidence:(running|stored|fixed)\./.test(key));
  return <details>
    <summary>장치·펌웨어 관측 정보</summary>
    <dl className="asset-evidence">
      <div><dt>유형</dt><dd>{component.componentType}</dd></div>
      <div><dt>수집 버전</dt><dd>{component.version || "미확인"}</dd></div>
      {observed.map(([key, label]) => <div key={key}><dt>{label}</dt><dd><code className="wrap">{values.get(key)}</code></dd></div>)}
      {versions.map(([key, value]) => <div key={key}><dt>{key.slice("evidence:".length)}</dt><dd>{value}</dd></div>)}
    </dl>
    <p>패치 완료 여부는 제조사 권고와 현재 적용 상태를 함께 확인합니다.</p>
    {!values.size && <p>상세 수집 근거가 제공되지 않았습니다.</p>}
  </details>;
}
