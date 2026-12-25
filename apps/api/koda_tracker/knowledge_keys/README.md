# 지식 자료 서명 공개키

이 폴더의 공개키로 서명된 지식 자료(`knowledge`)만 Tracker가 받습니다. 업로드한 파일이나 화면으로는 바꿀 수 없고, Tracker 이미지를 업데이트해야 바뀝니다.

- **등록:** `KEY_ID`마다 `koda-knowledge-<KEY_ID>.rsa.pub.pem`과 `koda-knowledge-<KEY_ID>.mldsa.pub.pem`을 함께 넣습니다. 하나만 있거나 읽을 수 없으면 그 `KEY_ID`만 쓰지 않고, 상태 조회의 `brokenKeyIds`에 표시합니다.
- **교체:** 새 키를 더하고 옛 공개키는 남겨 둡니다. 사용 중인 자료나 바로 이전 자료를 서명한 공개키를 지우면 그 자료를 쓸 수 없습니다.
- **폐기:** `revoked.txt`에 `KEY_ID`를 한 줄에 하나씩 적습니다. 설명은 `#`으로 시작하는 줄에 따로 적습니다. `KEY_ID`가 아닌 줄이 있으면 지식 자료를 모두 멈춥니다. 그 키로 서명한 자료는 새로 반입하거나 되돌릴 수 없고, 이미 활성인 자료도 쓰지 않습니다.
- **넣지 않는 것:** 개인키(`*.key.pem`)와 `test-`로 시작하는 시험용 키.

## 등록된 키

공개키의 지문은 `openssl pkey -pubin -in <파일> -outform DER | shasum -a 256`으로 확인합니다.

| KEY_ID | 만든 날 | RSA-3072 지문(SHA-256) | ML-DSA-87 지문(SHA-256) |
|---|---|---|---|
| `20261225` | 2026-12-25 | `c83e0769c85d41c88d96f0e824660e487b870f08d101847a5c97ee7aa89fab3e` | `ddf75d9fdcd80307fe088e7316c073fbad5ca9791eada8bb73f19aa1ed53570e` |
