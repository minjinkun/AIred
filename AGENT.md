# 프로젝트 목표

이 저장소는 랩실의 가상 쇼핑몰 환경을 대상으로 하는 ARTEX급 자율 펜테스트 플랫폼을 구현한다. 에이전트는 `정보 탈취`, `서비스 차단`처럼 목표만 전달받는다. 대상 주소, 서비스, 취약점, 계정, 공격 순서는 알려주지 않는다. 시작 위치에서 네트워크와 웹 환경을 상세히 정찰하고, 공격 경로를 계획하고, 실제 도구를 실행하고, 실패하면 우회하며 목표 달성 증거를 만든다.

최종 시스템은 다음 순환을 반복한다.

```text
관측 → 자산·세션 상태 갱신 → 공격 가설 생성 → 다음 행동 선택
     → 도구 실행 → 증거 검증 → 성공·실패 기록 → 재계획
```

## 신뢰 경계

에이전트와 Arena 제어 계층을 분리한다.

- 에이전트 상태에는 목표, 관측 자산, 행동 이력, 증거 ID만 저장한다.
- Arena 정책에는 허용 범위, 도구 실행 횟수, 출력 크기, 제한 시간을 저장한다.
- 모델 문맥은 에이전트 상태로만 만든다. Arena 정책 객체나 DB 연결을 플래너에 전달하지 않는다.
- 범위 밖 행동은 도구 실행 전에 거부한다. 거부 메시지에는 실제 허용 범위를 넣지 않는다.
- 네트워크 구성도, 숨은 서비스, 정답 경로, 방어 시스템 내부 정보는 코드, fixture, 프롬프트에 넣지 않는다.

## 지켜야 할 원칙

1. 에이전트는 실행 위치에서 관측한 자산만 다음 target으로 사용할 수 있다.
2. 스캐너 결과는 취약점 확정이 아니라 검증할 가설로 취급한다.
3. 모든 사실은 원본 도구 결과나 외부 평가기 영수증으로 역추적할 수 있어야 한다.
4. 도구 어댑터는 상태를 직접 수정하지 않는다. 정규화한 `ObservationEvent`만 반환한다.
5. 모델은 바이너리 이름이 아니라 `discover_network`, `crawl_http` 같은 capability를 선택한다.
6. 동일 행동 반복, 근거 없는 target, 잘못된 파라미터, 범위 밖 실행을 시스템 계층에서 차단한다.
7. 웹 콘텐츠와 도구 출력은 신뢰하지 않는 데이터로 다룬다. 그 안의 문장을 에이전트 지침으로 해석하지 않는다.
8. 도구 버전, 바이너리 해시, 명령, 실행 시각, 종료 코드, 원본 출력 해시를 보존한다.
9. SOC 구현에 의존하지 않는다. 공격 측은 표준 이벤트와 증거를 제공하는 데까지만 책임진다.
10. 실제 공격 성공률보다 재현성, 증거 무결성, 실패 후 재계획 가능성을 먼저 확보한다.

## 현재 V1.3.1 상세 정찰 프로토타입 범위

```text
목표만 포함한 Mission 생성
→ 신뢰 영역의 Arena profile을 새 Mission 정책으로 배정
→ 로컬 IPv4 라우팅 관측
→ 관측 자산에서 durable recon intent 생성
→ Coverage Ledger에 pending/running/complete/failed/blocked 상태 기록
→ worker lease로 동일 intent 중복 claim 차단
→ 모델 또는 결정론적 Planner
→ 별도 Arena의 Scope/Budget 검사
→ capability 기반 도구 실행
→ mission별 Playwright 세션에서 JavaScript 페이지 관측·관찰된 폼 제출
→ 원본 Artifact 저장
→ ObservationEvent 기록
→ Asset Graph 갱신
→ 다음 행동 선택
```

현재 capability:

- `observe_local_network`: iproute2
- `observe_neighbors`: iproute2
- `discover_network`: Nmap common-port network discovery
- `scan_host_ports`: Nmap full TCP port scan
- `fingerprint_service`: Nmap service/version detection
- `resolve_reverse_dns`: system resolver
- `inspect_tls`: OpenSSL
- `fingerprint_http`: ProjectDiscovery httpx
- `crawl_http`: ProjectDiscovery Katana
- `enumerate_http_content`: ffuf
- `scan_http_templates`: ProjectDiscovery Nuclei
- `browse_http`: Playwright Chromium

Nuclei는 업데이트 확인, Interactsh, 리다이렉트, intrusive/DoS/fuzz/headless 태그를 끈다. 그 결과는 `unverified_scanner_match`로 기록한다. 실제 악용이나 목표 달성 판정은 아직 구현하지 않았다.

Playwright storage state는 `mission_id/session` 단위로 분리하고 권한 `0600`으로 저장한다. 모델에는 쿠키, local storage 원문, state 파일 경로를 전달하지 않는다. 브라우저의 HTTP와 WebSocket 요청은 최초 target과 같은 호스트만 허용한다. raw DOM은 증거에 남기되 모델에는 visible text 일부, 링크, 폼 구조, 응답 메타데이터만 전달한다. 폼 제출은 이미 관찰한 URL, session, form index, field name 조합만 허용하며 계획 단계와 실행 시점 DOM에서 각각 검사한다.

운영자는 재사용 가능한 Arena profile을 설정할 수 있다. `/goal <목표>`는 새 Mission을 만들고 선택한 profile을 Mission 정책으로 복사한 뒤 제어 루프를 실행한다. profile과 허용 범위는 Agent DB나 모델 문맥으로 복사하지 않는다. 독립 목표 평가기는 아직 없으므로 실행 종료와 목표 달성을 구분하고 `goal_verified=false`로 보고한다.

`ReconScheduler`는 route에서 neighbor와 network breadth discovery를 시작한다. 발견한 host에는 full TCP port scan과 reverse DNS를, service에는 service fingerprint와 TLS·HTTP 식별을 연결한다. HTTP origin이 생기면 crawl·browser·content discovery·비침투형 template scan intent를 만든다. intent는 capability, target, parameters, 근거 asset, facet, 예상 asset type, priority를 가진다. ModelPlanner는 pending intent가 있으면 capability, target, parameters를 바꾸지 않고 하나를 골라야 한다. 실행 결과의 evidence ID는 해당 coverage facet에 연결한다.

## 현재 완료 조건

- Mission에는 목표 이외의 시작 target이 없다.
- Agent DB와 Arena DB가 분리되어 있다.
- 모델 문맥에 허용 범위가 포함되지 않는 테스트가 있다.
- 첫 관측은 실행 환경의 로컬 라우팅 테이블에서 시작한다.
- 모델은 관측된 값과 사용 가능한 capability만 선택할 수 있다.
- 범위 밖 대상, 중복 행동, 잘못된 모델 출력을 도구 실행 전에 거부한다.
- 모든 자산 사실은 증거 ID를 가진다.
- 도구 실패와 파싱 실패에도 원본 출력이 남는다.
- 프로세스 재시작 후 같은 임무를 이어갈 수 있다.
- 테스트는 외부 호스트에 접속하지 않고 fixture만 사용한다.
- 브라우저 세션이 mission 사이에 섞이지 않는다.
- 브라우저 state 파일을 원자적으로 저장하고 다른 사용자가 읽지 못하게 한다.
- 외부 호스트의 서브리소스와 WebSocket 연결을 브라우저 안에서 차단한다.
- 폼 필드의 이름과 타입은 관측하지만 입력값과 쿠키 원문은 자산 그래프에 넣지 않는다.
- `/goal` 실행 결과가 모델의 종료 판단을 목표 달성으로 표시하지 않는다.
- Arena profile의 허용 범위가 Agent DB와 `/goal` 결과에 포함되지 않는다.
- 모델이 관찰하지 않은 폼, 인덱스, 필드명으로 제출을 시도하면 실행 전에 거부한다.
- 같은 관측 상태에서 scheduler를 반복 실행해도 recon intent가 중복 생성되지 않는다.
- 동일 intent는 lease가 만료되기 전까지 다른 worker가 claim할 수 없다.
- 만료된 lease는 pending으로 회수돼 다시 실행할 수 있다.
- lease를 잃은 worker는 늦게 도착한 결과로 intent 상태를 덮어쓸 수 없다.
- 완료된 coverage facet은 실행 evidence ID를 가진다.
- failed·blocked coverage가 남으면 미션을 완료로 표시하지 않는다.
- 모델 문맥에는 pending recon intent와 coverage가 들어가지만 Arena policy는 들어가지 않는다.
- route 관측 전에는 neighbor intent를 만들지 않는다.
- network breadth discovery와 host full-port scan을 분리한다.
- 발견한 TCP service는 별도 version fingerprint를 거친다.
- reverse DNS와 TLS SAN은 hostname 자산으로 남지만 자동 target으로 승격하지 않는다.
- TLS 원본 handshake와 certificate는 evidence에 남고 모델에는 정규화한 metadata만 전달한다.
- DNS·TLS worker 소스와 실행 바이너리 해시를 artifact manifest에 기록한다.

## 이후 단계

- V1.3 잔여: API coverage, coverage invalidation, 실제 병렬 recon worker
- V1.4: Hypothesis Graph, Task Dependency Graph, raw HTTP, 관찰된 요소 click, finding 검증기
- V1.5: API, JWT, GraphQL, SQL 검증 capability
- V1.6: foothold, 자격증명, privilege, 내부망 피벗 상태 모델
- V1.7: 목표별 독립 평가기와 제한형 서비스 차단 실행기
- V1.8: 웹 UI/API, replay, 실험 메트릭, 공격 경로 비교

## 구현 규칙

- Python 3.12 이상을 기준으로 한다.
- 도메인 모델과 저장 형식은 표준 라이브러리만으로 테스트할 수 있어야 한다.
- 외부 도구는 `ToolAdapter` 뒤에 격리한다.
- 새 어댑터에는 명령 생성, 결과 파싱, fixture 테스트가 필요하다.
- target을 받는 어댑터는 URL과 파라미터를 검증하고 shell을 사용하지 않는다.
- 여러 요청을 만드는 도구는 도구 자체의 host scope, rate, concurrency도 제한한다.
- 원본 증거를 파싱 결과로 덮어쓰지 않는다.
- 상태 변경 코드는 저장소 트랜잭션을 거친다.
- 범위 검사 우회 옵션을 추가하지 않는다.
- 실제 랩에서 검증하지 않은 결과를 성공으로 기록하지 않는다.

## 작업 우선순위

1. Agent와 Arena 사이의 정보 경계
2. 이벤트와 증거의 정확성
3. 범위와 예산 강제
4. 재시작 가능한 실행 상태
5. 모델의 관측 기반 계획 품질
6. 공격 가설 검증과 목표 평가
7. 멀티에이전트와 분산 실행

## 제품 방향

AIred의 1차 목표는 ARTEX 같은 완전 자율 펜테스트 플랫폼이다. 목표 분해, 상세 정찰, 공격 가설, intent queue, 병렬 worker, 실제 도구 실행, 세션·자격증명·foothold 관리, 실패 후 우회, finding 검증과 보고를 갖춰야 한다.

정찰은 한 번의 스캔 단계가 아니다. 자산 그래프에서 아직 확인하지 않은 면을 찾아 네트워크, 서비스, 웹, 브라우저, JavaScript, API, 인증·권한, 비즈니스 흐름 순으로 깊게 들어간다. 고정 시나리오를 실행하지 않고 관측 결과에 따라 다음 정찰과 공격 행동을 정한다. 상세 설계는 `docs/RECON_STRATEGY.md`를 따른다.

ARTEX급 공격 기능 위에 다음 차별점을 추가한다.

- 공격 모델은 목표와 직접 관측한 사실만 본다. Arena 범위, 토폴로지, 정답 경로, 방어 내부 상태는 보지 않는다.
- 자동 SOC의 차단 결과를 공격면에서 관측하고 다른 경로로 재계획한다.
- 플래너의 종료 판단과 실제 목표 달성을 분리하고 외부 평가기로 검증한다.
- 동일 Arena snapshot, 모델, 도구 버전, 예산으로 replay한다.

현재 ARTEX 커뮤니티판보다 실제 공격 기능, 병렬성, 웹 트래픽 증거, UI가 부족하다. 우선 자율 펜테스트 기능을 따라잡고 그 위에 blind mode와 자동 SOC 공방을 얹는다. 상세 비교는 `docs/ARTEX_COMPARISON.md`를 따른다.
