# ARTEX 비교와 AIred의 방향

작성 기준일은 2026년 12월 21일이다. 비교 대상은 삭제된 원본 ARTEX가 아니라 현재 공개 개발 중인 [BaaRai/ARTEX 커뮤니티판](https://github.com/BaaRai/ARTEX)이다. 원본 저장소는 2026년 10월 내려갔고 이후 버전은 독립 포크다. 따라서 과거 ARTEX 분석을 현재 커뮤니티판에 그대로 적용하면 안 된다. [CERT-EU 설명](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex), [Google Threat Intelligence 분석](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)

## 먼저 내릴 결론

현재 실제 침투 기능은 ARTEX가 앞선다. ARTEX는 planner와 병렬 worker, 이중 그래프, Bash·HTTP 실행, MITM 트래픽 기록, finding 재검증, 브라우저 takeover, 승인 큐, sandbox egress, 대시보드까지 갖췄다. AIred는 목표 기반 정찰, 제한된 웹 상호작용, 증거 저장이 가능한 초기 프로토타입이다. 지금 AIred가 ARTEX보다 뛰어나다고 주장할 근거는 없다.

AIred의 승부처는 범용 펜테스트 자동화가 아니다. 공격자에게 실험망의 정답을 주지 않고 자동 SOC와 반복 대결시킨 뒤, 외부 평가기로 결과를 측정하는 연구 하네스다.

## 현재 비교

| 항목 | ARTEX 커뮤니티판 | AIred 현재 | 판단 |
|---|---|---|---|
| 입력 | 목표, task scope, 대상 자산 | `정보 탈취`, `서비스 차단` 같은 목표 | AIred가 blind 실험에 적합 |
| 시작점 | 등록·동기화한 자산과 scope를 planner가 조회 | 실행 위치의 라우팅 테이블부터 관측 | AIred의 차별점 |
| 계획 | goal → intent, 이중 그래프, 병렬 worker, 공유 todolist | 한 번에 action 하나를 고르는 단일 planner | ARTEX 우세 |
| 실행 자유도 | sandbox 안의 Bash, HTTP, MCP, skill | 스키마가 고정된 capability adapter | ARTEX는 강력하고 AIred는 통제하기 쉬움 |
| 범위 통제 | target gate, 승인, deny rule, sandbox egress | 별도 Arena DB의 ScopeGuard, 도구별 host 제한 | ARTEX의 런타임 egress가 더 성숙 |
| 웹 | MITM 기록, 브라우저 extension, operator takeover, replay | 격리 Playwright session, 관찰된 form 제출 | ARTEX 우세 |
| 증거 | request/response와 finding 결합, retest, 암호화 | 명령·도구 해시·stdout·stderr·manifest 해시와 ObservationEvent | 목적이 다름 |
| 성공 판정 | planner의 `prove_goal`, 증거 기반 finding 상태 | 독립 평가기 미구현, 현재는 항상 `goal_verified=false` | AIred는 오판을 성공으로 기록하지 않지만 평가기는 아직 없음 |
| 운영 | Next.js UI, PostgreSQL, API, 다중 LLM | CLI, SQLite | ARTEX 우세 |
| 연구 반복성 | task archive와 activity 제공 | 고정 도구 버전, 결정론적 planner, 원본 artifact, 별도 Arena 상태 | AIred가 집중할 영역 |
| 라이선스 | AGPL-3.0 | 랩실 독자 자산 | AIred를 독립 구현하면 AGPL 파생 의무를 피할 수 있음 |

ARTEX 커뮤니티판은 2026년 12월 현재 원본보다 통제가 강화됐다. README에는 scope/target gate뿐 아니라 sandbox egress, 승인 규칙, 예산, noise governor, prompt-injection framing이 명시돼 있다. “ARTEX에는 기술적 scope 강제가 없다”는 과거 분석만 근거로 AIred의 우위를 주장하면 틀린 비교가 된다. [ARTEX README의 control 설명](https://github.com/BaaRai/ARTEX#control-without-slowing-down)

## 다른 자율 공격 프로젝트와의 위치

- [PentAGI](https://github.com/vxcontrol/pentagi)는 사용자가 target과 goal을 주면 여러 agent가 Docker sandbox에서 Nmap, Metasploit, sqlmap 등 20개 이상의 도구를 실행한다. 장기 memory와 knowledge graph도 제공한다.
- [PentestGPT](https://github.com/GreyDGL/PentestGPT)는 target을 받아 정찰, 취약점 식별, 보고 단계로 넘기는 자동 파이프라인을 제공한다. 초기의 대화형 보조 도구보다 자동화 범위가 넓어졌다.
- [ARTEMIS 연구](https://arxiv.org/abs/2512.09882)는 약 8,000대 규모 대학망에서 동적 sub-agent와 자동 triage를 평가했다. 논문은 9개 유효 취약점과 82% valid submission rate를 보고했지만, agent의 false positive와 GUI 작업 실패도 확인했다.

세 프로젝트 모두 주어진 target에서 공격 수행력을 높이는 데 초점을 둔다. AIred는 target을 모델에 주지 않고 실행 위치에서 찾게 하며, 자동 SOC가 개입한 뒤 공격 비용과 경로가 어떻게 바뀌는지를 외부 평가기로 재는 쪽에 초점을 둔다. 이 방향을 지키지 않으면 AIred는 기능이 적은 ARTEX나 PentAGI가 된다.

## AIred가 가져갈 차별점

### 1. 목표만 아는 공격자

ARTEX의 planner는 coverage와 scope를 읽고 등록 자산을 탐색한다. AIred 모델은 Arena policy를 받지 않고 직접 관측한 자산만 본다. 이 구조는 공격 성능을 높이기보다는 실험의 정보 비대칭을 보존한다. 네트워크 구성도나 정답 공격 경로가 모델 문맥에 섞여 성능이 부풀려지는 일을 막는다.

### 2. 공격자 판단과 실험의 진실 분리

LLM이 “탈취 성공”이라고 말하는 것과 실제 정보가 외부 sink에 도착한 것은 다르다. AIred는 planner가 멈춰도 `goal_verified=false`를 유지한다. 다음 단계에서는 Arena 전용 evaluator가 공격자에게 숨긴 canary receipt, 서비스 SLO, DB 상태를 확인해야 한다. 이 계층이 완성되면 모델 자기평가에 의존하는 시스템보다 연구 타당성이 높아진다.

### 3. 자동 SOC와의 폐루프 공방

ARTEX는 자율 펜테스트가 중심이다. AIred의 최종 실험 단위는 공격 성공 하나가 아니라 다음 순환이다.

```text
공격 관측·행동 → SOC 탐지·차단 → 공격자의 실패 관측 → 재계획
              → 외부 평가기 판정 → replay와 지표 비교
```

공격자는 SOC의 내부 alert나 차단 규칙을 직접 보지 않는다. 연결 실패, 응답 변화, 계정 잠금처럼 공격면에서 관측 가능한 결과만 받아야 한다. 그래야 방어 에이전트가 바뀌었을 때 공격 경로와 비용이 어떻게 변하는지 비교할 수 있다.

### 4. 도구가 아니라 실험을 재현

AIred는 실행 명령, 도구 버전과 실행 파일 해시, 원본 출력, 파싱 이벤트를 연결한다. 앞으로 Arena snapshot, 모델 ID와 sampling 설정, 방어 정책 revision, evaluator receipt까지 묶어야 한다. 같은 조건에서 공격 경로가 얼마나 달라지는지 비교하는 것이 목표다.

## 우위를 만들기 위한 구현 순서

1. Hypothesis Graph와 Task Dependency Graph를 만든다. 가설마다 근거, 전제조건, 반증, 다음 검증 행동, 비용을 기록한다.
2. 정보 탈취 evaluator를 만든다. Arena가 canary를 발급하고 외부 sink가 receipt에 서명한다. 공격 모델은 정답 값과 판정 로직을 보지 못한다.
3. 서비스 차단 evaluator를 만든다. 별도 probe가 latency, error rate, availability를 측정하고 제한 시간과 회복 여부까지 판정한다.
4. mitmproxy 기반 HTTP 원본 증거와 replay를 붙인다. finding은 request/response와 재현 결과가 있을 때만 승격한다.
5. credential, foothold, privilege, session provenance를 상태 모델에 추가한다.
6. API, JWT, GraphQL, SQL 검증 도구를 조건부 capability로 추가한다. 임의 shell은 마지막에 격리 worker와 함께 도입한다.
7. 공방 event schema와 실험 지표를 만든다. time-to-objective, time-to-detect, 차단 후 회복 시간, tool call 수, request 수, 경로 다양성, false success를 기록한다.
8. 단일 planner가 장기 과제를 안정적으로 수행한 뒤에만 병렬 worker를 추가한다. 여러 worker가 같은 자산을 중복 공격하는 현상도 지표로 남긴다.

## 판단 기준

AIred가 ARTEX보다 낫다고 말할 수 있는 조건은 공격 기능 개수가 많아졌을 때가 아니다. 다음 질문에 수치로 답할 수 있을 때다.

- 공격자에게 정답이나 scope를 보여주지 않고도 목표에 도달하는가?
- 모델이 주장한 성공과 외부 evaluator의 판정이 얼마나 일치하는가?
- 같은 조건에서 결과를 replay할 수 있는가?
- SOC가 차단한 뒤 공격자가 다른 경로를 찾는가?
- 방어 정책 A와 B가 공격 비용과 성공률을 얼마나 바꾸는가?
- 모든 결론을 원본 증거와 evaluator receipt로 추적할 수 있는가?

그 전까지는 ARTEX보다 강한 공격 도구가 아니라, ARTEX와 다른 실험 목적을 가진 초기 하네스라고 설명하는 편이 정확하다.
