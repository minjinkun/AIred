# V1 설계

## 경계

V1은 공격 성공을 자동화하는 단계가 아니라, 이후의 공격 계획이 의존할 실행 기반을 만든다. 외부 도구 결과가 원본 증거와 함께 자산 상태로 반영되고, 그 상태가 다음 행동을 바꾸는 데까지를 한 사이클로 본다.

V1에 포함하는 capability:

- `discover_network`: 허용된 seed에서 호스트와 서비스를 찾는다.
- `fingerprint_http`: 관측된 서비스가 HTTP인지 확인하고 엔드포인트 메타데이터를 수집한다.

V1에서 제외하는 항목:

- LLM 기반 공격 가설 생성
- 브라우저와 다중 사용자 세션
- 취약점 악용 및 후속 침투
- 서비스 차단 실행
- 외부 성공 평가기

## 컴포넌트

```text
ReconPlanner
   │ Action
   ▼
ReconEngine ── ScopeGuard/BudgetGuard
   │
   ▼
ToolRegistry ── ToolAdapter ── subprocess
                                  │
                                  ▼
                            EvidenceStore
                                  │
                                  ▼
                              Parser
                                  │ ObservationEvent[]
                                  ▼
                             SQLiteStore
                                  │
                                  ▼
                             Asset Graph
```

## 상태와 불변 조건

### Mission

`objective`만 목표 의미를 가진다. `seed_targets`와 `allowed_targets`는 `ArenaPolicy`에 저장한다. 따라서 모델 문맥을 구성할 때 정책 내부의 seed나 범위는 필요 이상으로 노출하지 않을 수 있다.

### Action

행동은 capability, target, parameters, rationale로 구성한다. 정렬된 JSON을 SHA-256으로 해시한 값을 fingerprint로 사용한다. 이미 완료했거나 실패한 동일 행동은 Planner가 다시 선택하지 않는다.

### Artifact

도구 실행마다 별도 디렉터리에 다음 파일을 저장한다.

- `manifest.json`: 명령, 실행 시각, 종료 코드, 파일 해시
- `stdout.bin`: 원본 표준 출력
- `stderr.bin`: 원본 표준 오류

파서는 저장된 원본과 같은 바이트를 입력으로 받는다. 파싱에 실패해도 원본은 남는다.

### ObservationEvent

어댑터는 자산 하나에 대한 이벤트를 만든다. 이벤트는 자산 키, 자산 종류, 사실, 관계, 증거 ID를 가진다. 저장소는 이벤트를 append-only로 보관하고 자산 및 관계 테이블을 projection으로 갱신한다.

## 실패 처리

- 범위 위반: 도구를 실행하지 않고 단계 자체를 거부한다.
- 예산 초과: 도구를 실행하지 않고 `budget_exhausted`를 반환한다.
- 바이너리 없음: 작업을 만들지 않고 설치가 필요한 도구를 보고한다.
- 도구 종료 코드 오류: stdout/stderr를 보존하고 job을 `failed`로 기록한다.
- 파싱 오류: 원본 증거를 보존하고 job을 `parse_failed`로 기록한다.
- 부분 결과: 파싱된 이벤트만 원자적으로 반영한다.

## 확장 지점

- `ToolAdapter` 구현을 추가해도 Planner와 저장소 계약은 바뀌지 않는다.
- SQLiteStore와 같은 메서드를 구현하는 PostgreSQLStore를 추가할 수 있다.
- ReconPlanner 대신 모델 기반 Planner를 주입할 수 있다.
- 외부 Goal Oracle은 증거 ID를 입력으로 받고 `GoalReceipt` 이벤트를 반환하게 한다.
- 분산 worker는 `ToolJob`을 기준으로 도입한다.
