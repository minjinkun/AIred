# AIred

가상 쇼핑몰 Cyber Range에서 목표만 받아 정찰을 시작하는 자율 공격 에이전트 하네스다. 모델에는 `정보 탈취`, `서비스 차단` 같은 목표와 에이전트가 직접 관측한 사실만 전달한다. 실험망 주소, 허용 범위, 숨은 공격 경로는 모델 입력에 넣지 않는다.

현재 V1.1은 다음 흐름을 구현한다.

```text
목표
  → 로컬 라우팅 관측
  → 모델이 관측 자산과 사용 가능한 capability를 보고 다음 행동 선택
  → 별도 Arena 계층이 범위와 예산 검사
  → 외부 도구 실행
  → 원본 증거 저장
  → ObservationEvent와 자산 그래프 갱신
  → 재계획
```

지원 capability는 다음과 같다.

- `observe_local_network`: `ip route`로 현재 실행 위치의 IPv4 경로 관측
- `discover_network`: Nmap으로 호스트와 서비스 발견
- `fingerprint_http`: httpx로 HTTP 엔드포인트 식별
- `crawl_http`: Katana로 동일 호스트 안의 링크와 API 경로 수집
- `enumerate_http_content`: ffuf와 내장 소형 wordlist로 경로 탐색
- `scan_http_templates`: Nuclei의 비침투형 템플릿 실행

Nuclei 결과는 성공이나 취약점 확정이 아니라 `unverified_scanner_match` 상태의 가설로 저장한다.

## 신뢰 경계

에이전트 상태와 Arena 정책은 물리적으로 다른 SQLite 파일을 사용한다.

```text
state.db                         arena.db
목표, 관측 자산, 실행 이력       허용 범위, 실행 횟수, 제한 시간
        │                            │
        └─ ModelPlanner              └─ ScopeGuard / BudgetGuard
```

`ModelPlanner`가 받는 문맥은 목표, 정규화된 관측, 최근 행동 상태, 사용 가능한 capability뿐이다. `arena.db`는 플래너에 전달하지 않는다. 범위 밖 행동이 나오면 실행하지 않고 거부 사실만 기록하며 허용 범위 값은 오류에 포함하지 않는다.

## 개발 환경

Python 3.12 이상이 필요하다. 테스트는 외부 호스트에 접속하지 않는다.

```bash
cd /home/v4nity/AIred
make test
make doctor
```

외부 도구는 `tools.lock.json`의 버전으로 고정했다. 최신 Go가 설치되어 있으면 아래 명령으로 httpx, Katana, ffuf, Nuclei를 설치할 수 있다. Nmap은 운영체제 패키지 관리자로 따로 설치한다.

```bash
make install-tools
make doctor
```

## 임무 생성과 Arena 설정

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

## 모델 플래너 실행

OpenAI 호환 `/chat/completions` API를 사용한다. URL과 모델 이름은 환경변수나 CLI 옵션으로 설정한다.

```bash
export AIRED_PLANNER=model
export AIRED_MODEL_BASE_URL=http://127.0.0.1:11434/v1
export AIRED_MODEL_NAME=<MODEL_NAME>

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  --artifacts var/artifacts \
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

## 주요 파일

- `src/offensive_agent/model_planner.py`: 모델 문맥과 행동 검증
- `src/offensive_agent/arena.py`: 모델과 분리한 정책 저장소
- `src/offensive_agent/engine.py`: 계획, 검사, 실행, 증거화 상태 전이
- `src/offensive_agent/adapters/`: 외부 도구 capability 어댑터
- `src/offensive_agent/storage.py`: 에이전트 상태와 자산 그래프
- `src/offensive_agent/evidence.py`: stdout, stderr, manifest 원본 증거
- `docs/V1_DESIGN.md`: 경계, 상태, 실패 처리 설계
