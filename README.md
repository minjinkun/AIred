# AIred

가상 쇼핑몰 Cyber Range에서 목표만 받아 정찰을 시작하는 자율 공격 에이전트 하네스다. 모델에는 `정보 탈취`, `서비스 차단` 같은 목표와 에이전트가 직접 관측한 사실만 전달한다. 실험망 주소, 허용 범위, 숨은 공격 경로는 모델 입력에 넣지 않는다.

현재 V1.3.1 네트워크 상세 정찰 수직 슬라이스까지 구현했다. 운영자가 Arena 프로필을 한 번 만든 뒤, 실험자는 `/goal 정보_탈취`처럼 목표만 입력해 새 미션을 시작할 수 있다.

```text
목표
  → 관측 자산에서 Coverage Ledger와 durable recon intent 갱신
  → 모델이 pending intent와 사용 가능한 capability를 보고 다음 행동 선택
  → worker lease로 중복 실행 차단
  → 별도 Arena 계층이 범위와 예산 검사
  → 외부 도구 실행
  → 필요하면 mission별 격리 브라우저로 JavaScript 렌더링·관찰된 폼 제출
  → 원본 증거 저장
  → ObservationEvent와 자산 그래프 갱신
  → 재계획
```

지원 capability는 다음과 같다.

- `observe_local_network`: `ip route`로 현재 실행 위치의 IPv4 경로 관측
- `observe_neighbors`: `ip neigh`로 IPv4 neighbor와 link-layer 단서 관측
- `discover_network`: Nmap common-port 탐색으로 네트워크 범위에서 호스트 발견
- `scan_host_ports`: 발견한 호스트의 전체 TCP 포트 탐색
- `fingerprint_service`: 열린 TCP 서비스의 protocol, product, version 식별
- `resolve_reverse_dns`: 관측한 IP의 PTR 이름 확인
- `inspect_tls`: OpenSSL로 TLS protocol, cipher, certificate, SAN 관측
- `fingerprint_http`: httpx로 HTTP 엔드포인트 식별
- `crawl_http`: Katana로 동일 호스트 안의 링크와 API 경로 수집
- `enumerate_http_content`: ffuf와 내장 소형 wordlist로 경로 탐색
- `scan_http_templates`: Nuclei의 비침투형 템플릿 실행
- `browse_http`: Playwright로 페이지를 렌더링하고 링크, 폼, 네트워크 메타데이터를 수집하거나 관찰된 폼을 제출

Nuclei 결과는 성공이나 취약점 확정이 아니라 `unverified_scanner_match` 상태의 가설로 저장한다.

Playwright 세션은 mission과 session 이름으로 격리한다. storage state에는 쿠키와 local storage가 들어갈 수 있으므로 `var/browser-sessions`에 권한 `0600`으로 저장하며 모델에는 파일 경로나 쿠키 값을 전달하지 않는다. 브라우저가 만드는 HTTP와 WebSocket 연결은 최초 target과 같은 호스트만 허용한다.

## 신뢰 경계

에이전트 상태와 Arena 정책은 물리적으로 다른 SQLite 파일을 사용한다.

```text
state.db                         arena.db
목표, 관측 자산, 실행 이력       허용 범위, 실행 횟수, 제한 시간
        │                            │
        └─ ModelPlanner              └─ ScopeGuard / BudgetGuard
        │
        └─ browser-sessions/         쿠키·local storage 원문, 모델 비공개
```

`ModelPlanner`가 받는 문맥은 목표, 정규화된 관측, 최근 행동 상태, 사용 가능한 capability뿐이다. `arena.db`는 플래너에 전달하지 않는다. 범위 밖 행동이 나오면 실행하지 않고 거부 사실만 기록하며 허용 범위 값은 오류에 포함하지 않는다.

## 개발 환경

Python 3.12 이상이 필요하다. 테스트는 외부 호스트에 접속하지 않는다.

```bash
cd /home/v4nity/AIred
make test
make doctor
```

외부 도구는 `tools.lock.json`의 버전과 릴리스 SHA-256으로 고정했다. 아래 명령은 공식 릴리스에서 httpx, Katana, ffuf, Nuclei를 내려받아 사용자 경로에 설치한다. Go toolchain은 필요하지 않다. Nmap, iproute2, OpenSSL은 운영체제 패키지 관리자로 설치한다.

```bash
make install-tools
make doctor
```

브라우저 capability는 Playwright Python 패키지와 Chromium의 OS 의존성이 필요하다.

```bash
python3 -m venv .venv
make install-browser PYTHON=.venv/bin/python
make doctor PYTHON=.venv/bin/python
```

`doctor`는 Python 패키지만 확인하지 않고 Chromium이 실제로 시작 가능한지도 검사한다.

## 임무 생성과 Arena 설정

반복 실험에서는 운영자가 Arena 프로필을 한 번 설정한다. 프로필은 `arena.db`에만 저장하며 모델 입력에 포함하지 않는다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --arena-db var/arena.db \
  arena-profile --name lab \
  --scope 192.0.2.0/24 --max-tool-runs 50 \
  --max-output-bytes 10485760 --tool-timeout 300
```

모델 서버를 설정한 다음 목표만 입력하면 미션 생성, 프로필 배정, 실행을 한 번에 처리한다.

```bash
export AIRED_MODEL_BASE_URL=http://127.0.0.1:11434/v1
export AIRED_MODEL_NAME=<MODEL_NAME>

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  --artifacts var/artifacts --browser-sessions var/browser-sessions \
  /goal 정보_탈취 --profile lab --max-steps 50
```

결과의 `termination`은 실행 루프가 멈춘 이유다. 현재 버전에는 독립 목표 평가기가 없으므로 `goal_verified`는 항상 `false`다. 모델이 `finish`를 반환했다는 이유만으로 정보 탈취 성공으로 처리하지 않는다. 설치부터 첫 실행까지의 전체 절차는 [실험 Quickstart](docs/EXPERIMENT_QUICKSTART.md)에 정리했다.

기존처럼 미션과 정책을 따로 만들 수도 있다.

임무 생성에는 목표만 넣는다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  init --objective 정보_탈취
```

출력된 mission ID를 사용해 운영자가 별도 단계에서 실행 범위와 예산을 설정한다. 아래 주소는 문서용 예시다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  arena-config --mission <MISSION_ID> \
  --scope 192.0.2.0/24 --max-tool-runs 50 \
  --max-output-bytes 10485760 --tool-timeout 300
```

## 기존 미션에서 모델 플래너 실행

OpenAI 호환 `/chat/completions` API를 사용한다. 모델 플래너가 기본값이며 URL과 모델 이름은 환경변수나 CLI 옵션으로 설정한다.

```bash
export AIRED_PLANNER=model
export AIRED_MODEL_BASE_URL=http://127.0.0.1:11434/v1
export AIRED_MODEL_NAME=<MODEL_NAME>

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  --artifacts var/artifacts --browser-sessions var/browser-sessions \
  run --mission <MISSION_ID> --max-steps 20
```

API 키가 필요한 서버는 `AIRED_MODEL_API_KEY`를 설정한다. 모델 응답은 JSON 행동 하나로 제한하며, 관측되지 않은 target, 없는 capability, 잘못된 파라미터, 중복 행동은 최대 세 번까지 재계획시킨다.

결정론적 플래너는 모델 없이 실행 기반을 점검할 때 사용한다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --planner deterministic \
  --db var/state.db --arena-db var/arena.db \
  run --mission <MISSION_ID> --max-steps 10
```

상태는 다음 명령으로 확인한다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  status --mission <MISSION_ID> --assets
```

상세 정찰 queue와 coverage는 `--recon`으로 확인한다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  status --mission <MISSION_ID> --recon
```

## 주요 파일

- `src/offensive_agent/model_planner.py`: 모델 문맥과 행동 검증
- `src/offensive_agent/recon.py`: 관측 자산에서 상세 정찰 intent와 coverage gap 생성
- `src/offensive_agent/browser_worker.py`: 격리 브라우저 실행과 storage state 저장
- `src/offensive_agent/arena.py`: 모델과 분리한 정책 저장소
- `src/offensive_agent/engine.py`: 계획, 검사, 실행, 증거화 상태 전이
- `src/offensive_agent/adapters/`: 외부 도구 capability 어댑터
- `src/offensive_agent/storage.py`: 에이전트 상태와 자산 그래프
- `src/offensive_agent/evidence.py`: stdout, stderr, manifest 원본 증거
- `docs/V1_DESIGN.md`: 경계, 상태, 실패 처리 설계
- `docs/V1_2_BROWSER.md`: 브라우저 세션과 네트워크 경계
- `docs/EXPERIMENT_QUICKSTART.md`: Arena 프로필부터 `/goal` 실행까지의 실험 절차
- `docs/ARTEX_COMPARISON.md`: ARTEX와의 현재 격차, AIred의 연구 포지셔닝과 개발 우선순위
- `docs/RECON_STRATEGY.md`: 네트워크부터 API·인증 흐름까지 이어지는 상세 정찰과 coverage 설계
