# FortiGate 대량 배포 도구 (MVP)

FortiOS REST API만 사용하여 FortiGate 장비에 공통 정책/객체를 일괄 배포하는 MVP입니다. UI는 최소 구성이며 안정성과 기능 동작을 우선합니다.

## 주요 기능
- CSV 기반 인벤토리 관리 (SQLite)
- 템플릿 기반 객체/정책 정의 및 버전 관리
- Plan(Dry-run) / Run / Verify 흐름
- AUTO 인터페이스 매핑 + BLOCKED 처리 + override
- FM_ 네이밍 규칙 적용
- 배치 동시 실행 (batch size=5), RTT 기반 POSTPONED, 10분 재시도 루프
- 실행 로그 집계 및 ZIP 다운로드

## 설치/실행

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

브라우저에서 `http://localhost:8000` 접속.

## CSV 포맷 예시

```csv
device_name,host,port,username,password_or_token,auth_type,tags
fg1,203.0.113.10,443,admin,token123,token,branch-a
fg2,203.0.113.11,443,admin,passw0rd,password,branch-b
```

## 템플릿 JSON 예시 (COMMON_ALLOW_INTERNAL_TO_DST v1)

```json
{
  "name": "COMMON_ALLOW_INTERNAL_TO_DST",
  "version": 1,
  "managed_addresses": [
    {"name": "LAN_1921681", "type": "ipmask", "subnet": "192.168.1.0/24"},
    {"name": "LAN_1921688", "type": "ipmask", "subnet": "192.168.8.0/24"},
    {"name": "DST_WHITELIST", "type": "ipmask", "subnet": "10.10.10.0/24"}
  ],
  "managed_addr_groups": [
    {"name": "SRC_LAN_1_GRP", "members": ["LAN_1921681"]},
    {"name": "SRC_LAN_8_GRP", "members": ["LAN_1921688"]}
  ],
  "managed_services": [],
  "reference_objects": [],
  "reference_services": [{"name": "HTTPS"}],
  "policy": {
    "name": "ALLOW_INTERNAL_TO_DST_HTTPS",
    "action": "accept",
    "schedule": "always",
    "service": ["HTTPS"],
    "nat": "enable",
    "logtraffic": "all",
    "dstaddr": "DST_WHITELIST"
  }
}
```

> **주의:** Managed 객체/정책은 항상 `FM_` 접두사로 생성되며, Reference 객체는 접두사를 붙이지 않습니다.

## Plan / Run 사용법

1. **Devices Import**: CSV 업로드 (`Target Devices`)
2. **Templates 확인**: 기본 템플릿이 자동 생성됨
3. **Plan**: `Deploy & Results` 영역에서 템플릿 ID 입력 후 `Plan` 클릭
4. **Run**: `Run` 클릭 시 배포 실행 (자동 재시도 포함)

### Plan 결과의 상태
- `READY`: 실행 가능
- `BLOCKED`: 사용자 override/수정 필요
- `POSTPONED`: RTT 정책에 의해 실행 지연

## BLOCKED 처리 / override 절차

- 인터페이스 매핑이 모호하거나 srcaddr가 결정되지 않으면 BLOCKED 처리됩니다.
- `/api/overrides/{device_id}` 에서 `srcintf`, `dstintf`, `srcaddr` 값을 저장하면 해당 장비는 이후 자동 배포에서 override가 우선 적용됩니다.

## 로그 다운로드

- `/api/runs/{run_id}/download`에서 ZIP 로그 다운로드 가능

## Mocking / Fixtures

개발 중 FortiGate 실장비 없이 테스트할 수 있도록 샘플 응답 JSON을 제공합니다:

- `fixtures/interfaces.json`
- `fixtures/routes.json`
- `fixtures/address.json`
- `fixtures/policies.json`

## 테스트

```bash
pytest
```

테스트는 다음 항목을 최소 검증합니다:
- 인터페이스 매핑 로직
- 객체 idempotent 로직
- 상태 분류
