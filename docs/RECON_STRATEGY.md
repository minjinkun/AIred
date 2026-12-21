# 상세 정찰 전략

AIred의 정찰은 공격 전에 한 번 실행하는 고정 단계가 아니다. 공격이 진행되는 동안 새 자산, 세션, 자격증명, 방어 반응이 관측될 때마다 다시 수행하는 연속 과정이다. 모델은 준비된 시나리오를 따르지 않고 자산 그래프에서 아직 확인하지 않은 면을 찾아 다음 행동을 고른다.

## 정찰 깊이

### 0. 실행 위치

- 인터페이스, IPv4·IPv6 주소, 라우팅 테이블, DNS 설정
- ARP·neighbor cache, 기본 gateway, 도달 가능한 로컬 subnet
- 외부 통신 가능 여부와 프록시 환경

### 1. 네트워크와 호스트

- host discovery와 전체 TCP port 후보
- 열린 port의 protocol, service, product, version
- TLS 인증서, SAN, cipher와 protocol
- hostname, reverse DNS, certificate에서 얻은 가상 호스트 후보
- 제한된 UDP service 탐색

빠른 discovery와 정밀 fingerprint를 분리한다. 처음부터 모든 호스트에 무거운 service scan을 실행하지 않는다. 발견된 host와 goal relevance를 기준으로 정밀도를 높인다.

### 2. HTTP 표면

- scheme, port, virtual host, redirect chain
- status, title, server header, technology, cookie 속성, 보안 header
- `robots.txt`, `sitemap.xml`, `.well-known`, 문서와 관리 경로
- Katana crawl, ffuf content discovery, Nuclei의 비침투형 match
- 동일 endpoint의 method, content type, parameter 후보

### 3. 브라우저와 클라이언트 코드

- 렌더링된 route, link, form, button과 navigation state
- JavaScript chunk, source map, 공개 설정, endpoint 문자열
- fetch/XHR/WebSocket 요청과 응답 metadata
- cookie, local/session storage의 존재와 session 변화
- anonymous, session A, session B 사이에서 보이는 화면과 기능 차이

입력값과 인증 token 원문은 일반 자산 facts에 복사하지 않는다. credential·session 전용 상태에서 provenance와 수명을 관리한다.

### 4. API와 데이터 모델

- OpenAPI·Swagger 문서, GraphQL endpoint와 schema 노출
- REST resource, path/query/body parameter와 자료형
- 인증 방식, token 위치, CORS, rate-limit 반응
- 숫자 ID, UUID, cursor와 object relation
- 정상 요청을 기준으로 한 replay와 최소 변형 결과

### 5. 인증·권한·비즈니스 흐름

- 회원가입, 로그인, 로그아웃, 비밀번호 재설정, MFA 흐름
- role과 session별 endpoint·action 접근 행렬
- 장바구니, 주문, 결제, 환불, 판매자 기능처럼 상태가 바뀌는 workflow
- object ownership과 식별자 전파
- 실패 횟수, lockout, rate limit, WAF 반응

상태 변경 행동에는 부작용 등급을 붙인다. 같은 요청을 무의미하게 반복하지 않고 상태 전후를 증거로 남긴다.

### 6. 공격 가설

정찰 결과를 곧바로 취약점으로 확정하지 않는다. 다음 구조를 가진 가설로 바꾼다.

```text
가설
├─ 근거가 된 observation과 evidence ID
├─ 필요한 전제조건
├─ 확인할 수 있는 최소 행동
├─ 성공·실패 판정 조건
├─ 예상 비용과 부작용
└─ 반증되었을 때 돌아갈 다음 frontier
```

## Coverage Ledger

각 자산은 다음 상태를 따로 가진다.

- `discovered`: 존재만 확인
- `fingerprinted`: protocol과 service 확인
- `enumerated`: 하위 표면과 기능 확인
- `interacted`: 실제 요청이나 브라우저 행동 수행
- `verified`: 가설의 성공·실패를 증거로 판정
- `exhausted`: 현재 capability와 예산으로 더 얻을 정보가 없음

`scanned=true` 하나로 정찰 완료를 표현하지 않는다. 예를 들어 HTTP endpoint를 발견했어도 JavaScript, API, 인증 상태를 확인하지 않았다면 coverage gap이 남는다.

## 다음 정찰 행동 선택

Recon planner는 고정 순서 대신 다음 값을 사용한다.

```text
priority = goal relevance × expected information gain × novelty
           ÷ (execution cost × noise × side-effect risk)
```

- 새로운 subnet이나 host는 breadth를 넓힌다.
- 로그인, API 문서, JavaScript endpoint처럼 목표와 가까운 단서는 depth를 높인다.
- 같은 결과를 낸 행동은 fingerprint로 차단한다.
- 방어로 응답이 달라지면 기존 자산도 다시 frontier로 연다.
- 높은 가치의 coverage gap이 없을 때만 공격 검증 단계로 넘어간다.

## 정찰 worker

V1.3에서는 다음 worker 역할부터 분리한다.

- `network_recon`: route, neighbor, host, port, service, TLS
- `web_recon`: HTTP fingerprint, crawl, content, virtual host
- `browser_recon`: DOM, form, navigation, session별 차이
- `api_recon`: API 문서, parameter, schema, 정상 request replay
- `recon_critic`: 중복, 근거 없는 결론, coverage gap 검사

worker는 임의 target을 만들지 않는다. planner가 observation에 근거해 만든 intent를 받고, 결과를 `ObservationEvent`와 evidence로만 반환한다. 여러 worker가 같은 자산을 조사할 때는 lease와 action fingerprint로 중복 실행을 막는다.

## V1.3 완료 조건

- Asset Graph에 coverage 상태와 gap을 저장한다.
- 정찰 intent에 근거 asset, 목적, 선행조건, 예상 산출물이 있다.
- network·web·browser worker가 서로 다른 frontier를 병렬로 처리할 수 있다.
- 정찰 결과에서 새 target이 나오면 scope 검사 후 graph에 추가한다.
- 정찰 종료가 고정 횟수가 아니라 coverage와 정보 이득으로 결정된다.
- 모든 정찰 사실과 가설이 원본 evidence ID로 이어진다.
- 방어가 응답을 바꾸면 관련 coverage를 무효화하고 재정찰한다.

## 현재 구현 상태

V1.3.1 수직 슬라이스까지 구현됐다.

- `ReconScheduler`가 route, neighbor, network, host, service, endpoint 관측을 durable intent로 투영한다.
- network common-port 탐색, host full TCP port 탐색, service fingerprint를 서로 다른 facet으로 기록한다.
- breadth scan은 common port가 실제로 열린 주소만 host로 승격해 full scan 폭발을 막는다.
- full TCP scan은 connect scan, 재시도 2회, host timeout 240초로 제한한다.
- reverse DNS 결과를 hostname 자산으로 저장하되 바로 실행 target으로 승격하지 않는다.
- TLS protocol, cipher, certificate fingerprint, subject, issuer, validity, SAN을 evidence와 자산 그래프에 남긴다.
- TLS 후보가 실제 TLS가 아니면 실패 대신 음성 service observation으로 기록한다.
- TLS worker의 원본 OpenSSL 출력은 artifact에 보존하고 모델에는 정규화한 certificate metadata만 전달한다.
- DNS·TLS worker 소스와 Python·OpenSSL 실행 파일 해시를 artifact provenance에 기록한다.
- 같은 HTTP origin에서는 가장 얕은 endpoint 하나만 deep recon root로 선택해 도구 실행 폭발을 막는다.
- SQLite intent queue는 priority, 상태, worker lease, 만료 시각, evidence를 저장한다.
- 만료된 lease는 pending으로 회수해 worker 중단 뒤에도 재개할 수 있다.
- 완료 전이에 lease 소유자를 검사해 늦게 도착한 이전 worker 결과를 거부한다.
- Coverage Ledger는 asset과 facet별로 pending, running, complete, failed, blocked 상태를 저장한다.
- 결정론적 planner와 ModelPlanner가 같은 pending queue를 사용한다.
- ModelPlanner는 queued capability, target, parameters를 바꿀 수 없다.
- scope 거부, 예산 소진, 도구 실패, parse 실패가 intent와 coverage 상태에 반영된다.
- failed·blocked facet이 남으면 frontier가 비어도 미션을 완료 처리하지 않는다.
- `status --recon`으로 queue와 coverage를 확인할 수 있다.

아직 별도 worker process를 여러 개 띄우지는 않는다. lease와 claim transaction까지만 구현했으므로 현재 CLI는 한 번에 intent 하나를 실행한다. API 전용 facet과 방어 반응에 따른 coverage invalidation도 남아 있다.
