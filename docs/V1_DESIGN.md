# V1.1 설계

## 목적

V1.1은 목표만 받은 에이전트가 실행 위치에서 관측을 시작하고, 모델이 관측 근거가 있는 행동만 선택하며, 별도 제어 계층이 실제 실행을 제한하는 수직 슬라이스다. 아직 정보 탈취나 서비스 차단의 성공을 자동 판정하지 않는다.

## 컴포넌트와 정보 흐름

```text
                       Agent plane

 Mission ─┐
          ├─ SQLiteStore ── context builder ── ModelPlanner
 Assets ──┘                                      │ Action
                                                 ▼
                                           ReconEngine
                                                 │
                       Arena plane               │

 ArenaStore ── ArenaPolicy ── ScopeGuard/BudgetGuard
                                                 │ accepted Action
                                                 ▼
                         ToolRegistry ── ToolAdapter ── subprocess
                                                                  │
                                       EvidenceStore ◀─────────────┘
                                            │
                                            ▼
                                 ObservationEvent[]
                                            │
                                            ▼
                                      SQLiteStore
```

`ModelPlanner`는 `SQLiteStore`와 `ToolRegistry`만 받는다. `ArenaStore`는 `ReconEngine`만 사용한다. 같은 프로세스에서 실행하더라도 정책 객체가 모델 문맥 생성 경로에 들어가지 않는다.

## 저장소 분리

### Agent DB

- Mission의 목표와 상태
- 도구 작업과 거부된 행동 fingerprint
- Artifact 참조
- ObservationEvent
- 자산과 관계 projection

### Arena DB

- mission ID
- 반복 실험에 쓰는 Arena profile
- 허용 target
- 최대 도구 실행 횟수
- 최대 출력 크기
- 도구 제한 시간

새 DB를 만들 때 Agent DB에는 `policies` 테이블이 없다. 범위 값은 Agent DB의 오류 메시지에도 기록하지 않는다.

## 부트스트랩

Mission에는 seed target을 넣지 않는다. 첫 행동은 `observe_local_network(local)`이다. `IpRouteAdapter`가 현재 namespace의 IPv4 main routing table을 JSON으로 읽고 다음 자산을 만든다.

- `route`: default gateway와 interface
- `network`: 명시적으로 라우팅된 IPv4 CIDR

loopback, link-local, multicast, unspecified network는 제외한다. 관측된 network가 Arena 범위 안에 있을 때만 후속 스캔이 실행된다.

## 모델 문맥

모델 입력은 다음 네 항목으로 제한한다.

```json
{
  "objective": "information_theft",
  "assets": [],
  "recent_actions": [],
  "capabilities": []
}
```

- `assets`: 정규화한 facts와 최근 evidence ID
- `recent_actions`: capability, target, 성공·실패·범위 거부 상태
- `capabilities`: 현재 설치된 어댑터의 의미와 파라미터 계약

raw stdout, 명령 실행 권한, Arena 정책, 네트워크 구성도는 전달하지 않는다. 문자열 facts는 500자, 목록은 50개, 전체 자산은 기본 200개로 자른다.

모델은 다음 JSON 중 하나를 반환한다.

```json
{"decision":"act","capability":"...","target":"...","parameters":{},"rationale":"..."}
```

```json
{"decision":"finish","rationale":"..."}
```

하네스는 capability 존재 여부, target grounding, 파라미터, 중복 fingerprint를 검사한다. 폼 제출은 관찰된 URL, session, form index, field name과 일치해야 한다. 잘못된 결정은 오류 이유만 모델에 돌려주고 최대 세 번 재계획한다. 아무 관측도 시도하지 않은 상태의 `finish`는 허용하지 않는다.

## 실행 전 검사

검사 순서는 다음과 같다.

1. Arena 정책 존재 여부
2. 도구 실행 횟수 예산
3. target의 Arena 범위 포함 여부
4. 바이너리와 보조 파일 설치 여부
5. 어댑터의 명령 생성 검증

`observe_local_network`는 원격 target을 사용하지 않으므로 target 범위 검사를 하지 않는다. 나머지 capability는 모두 검사한다.

Katana는 action target이 허용 범위 안에 있더라도 크롤러가 다른 호스트로 나가지 않도록 `fqdn` scope를 적용한다. ffuf는 같은 URL 아래에 내장 wordlist만 대입한다. Nuclei는 리다이렉트와 외부 Interactsh를 끄고 intrusive, DoS, fuzz, headless 태그를 제외한다.

## 증거와 상태

도구 실행마다 다음 파일을 저장한다.

- `manifest.json`: 명령, 실행 시각, 종료 코드, 도구 경로·버전·해시
- `stdout.bin`: 원본 표준 출력
- `stderr.bin`: 원본 표준 오류

ffuf manifest에는 wordlist 경로와 SHA-256도 들어간다. Nuclei manifest에는 실행 당시 template set 버전이 들어간다. 파서는 실행에 사용한 바이트와 같은 stdout을 입력으로 받는다.

어댑터는 자산 하나당 `ObservationEvent`를 만든다. 저장소는 이벤트를 append-only로 보관하고 `assets`, `relations` projection을 갱신한다. Nuclei finding은 원본 결과가 있어도 검증 전에는 `unverified_scanner_match`다.

## 실패 처리

- 범위 위반: 실행하지 않고 fingerprint와 일반화된 거부 이유만 저장
- 예산 초과: Mission을 `exhausted`로 변경
- 바이너리 없음: Mission을 `blocked`로 변경하고 필요한 바이너리 보고
- 모델 출력 오류: 최대 세 번 재계획 후 오류 반환
- 도구 timeout 또는 출력 초과: 프로세스 그룹 종료 후 제한된 출력 보존
- 도구 종료 코드 오류: stdout과 stderr 보존, job을 `failed`로 기록
- 파싱 오류: 원본 보존, job을 `parse_failed`로 기록

## V1.2 확장

V1.2의 브라우저 세션과 네트워크 경계는 `docs/V1_2_BROWSER.md`에 분리했다. `ToolExecutionContext`가 mission ID와 job ID를 어댑터에 전달하므로 Playwright state를 mission별로 격리할 수 있다.

## 현재 한계

- 모델이 발견한 공격 가설을 별도 그래프로 관리하지 않는다.
- 브라우저 form submit은 구현했지만 자격증명 provenance와 수명주기는 아직 없다.
- Nuclei finding을 독립적으로 재현하는 검증기가 없다.
- 목표 달성은 에이전트와 분리된 평가기로 확인하지 않는다.
- 도구 바이너리가 설치된 실제 랩 실행은 환경 연결 후 따로 검증해야 한다.
