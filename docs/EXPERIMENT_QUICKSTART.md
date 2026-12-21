# 실험 Quickstart

이 문서는 AIred를 새 환경에서 목표 기반 실험까지 올리는 최소 절차다. Arena 범위 설정은 운영자가 하고, 에이전트에는 목표만 입력한다.

## 1. 설치 상태 확인

Python 3.12 이상을 사용한다.

```bash
cd /home/v4nity/AIred
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser]'
make install-tools
make doctor PYTHON=.venv/bin/python
```

`make install-tools`는 `tools.lock.json`에 기록된 공식 릴리스와 SHA-256을 사용한다. Go toolchain은 필요하지 않다. Nmap과 Playwright의 Linux 라이브러리는 운영체제 패키지 관리자로 설치해야 한다. `doctor`에서 사용할 capability의 `available` 값이 `true`인지 확인한다.

브라우저 설치는 다음 명령으로 처리한다. `--with-deps`가 시스템 패키지를 설치하므로 sudo 권한이 필요할 수 있다.

```bash
make install-browser PYTHON=.venv/bin/python
```

## 2. Arena 프로필 설정

아래 CIDR은 문서용 예시다. 실제 Cyber Range에서 허용한 범위로 바꾼다.

```bash
PYTHONPATH=src .venv/bin/python -m offensive_agent \
  --arena-db var/arena.db \
  arena-profile --name lab \
  --scope 192.0.2.0/24 \
  --max-tool-runs 50 \
  --max-output-bytes 10485760 \
  --tool-timeout 300
```

이 작업은 최초 한 번이면 된다. 프로필은 `arena.db`에 저장되고 Agent DB나 모델 문맥에는 들어가지 않는다.

## 3. 모델 서버 설정

AIred는 OpenAI 호환 `/chat/completions` API를 사용한다. Ollama를 쓴다면 OpenAI 호환 endpoint와 실제 모델 이름을 지정한다.

```bash
export AIRED_MODEL_BASE_URL=http://127.0.0.1:11434/v1
export AIRED_MODEL_NAME=<MODEL_NAME>
```

API 키가 필요한 서버는 `AIRED_MODEL_API_KEY`도 설정한다.

## 4. 목표 실행

```bash
PYTHONPATH=src .venv/bin/python -m offensive_agent \
  --db var/state.db \
  --arena-db var/arena.db \
  --artifacts var/artifacts \
  --browser-sessions var/browser-sessions \
  /goal 정보_탈취 --profile lab --max-steps 50
```

`/goal`은 다음 작업을 한 번에 수행한다.

1. 목표만 가진 새 Mission 생성
2. 신뢰 영역에서 Arena 프로필을 Mission 정책으로 배정
3. 로컬 라우팅 관측부터 제어 루프 실행
4. 실행 단계, 자산 수, 종료 이유를 JSON으로 출력

출력 예시는 다음과 같다.

```json
{
  "experiment": {
    "mission_id": "mission_...",
    "objective": "information_theft",
    "planner": "model",
    "profile": "lab"
  },
  "outcome": {
    "goal_verified": false,
    "termination": "complete"
  }
}
```

`complete`는 실행 가능한 정찰 intent가 없고 모든 coverage facet이 완료됐다는 뜻이다. 정보 탈취 성공을 뜻하지 않는다. 현재 독립 목표 평가기가 없기 때문에 `goal_verified`는 항상 `false`다.

## 5. 중단된 미션 확인과 재개

결과의 Mission ID로 자산과 상태를 확인한다.

```bash
PYTHONPATH=src .venv/bin/python -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  status --mission <MISSION_ID> --assets
```

정찰 queue, coverage 상태, 실패 원인은 `--recon`으로 함께 확인한다.

```bash
PYTHONPATH=src .venv/bin/python -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  status --mission <MISSION_ID> --assets --recon
```

step 제한으로 멈춘 `ready` 미션은 이어서 실행할 수 있다.

```bash
PYTHONPATH=src .venv/bin/python -m offensive_agent \
  --db var/state.db --arena-db var/arena.db \
  --artifacts var/artifacts --browser-sessions var/browser-sessions \
  run --mission <MISSION_ID> --max-steps 50
```

## 현재 프로토타입의 경계

- 모델은 관찰된 target만 선택할 수 있다.
- reverse DNS와 TLS SAN에서 얻은 hostname은 자산으로 기록하지만 자동 target으로 사용하지 않는다.
- host full TCP scan은 최대 240초 뒤 중단되며 Arena의 더 짧은 tool timeout이 있으면 그 값을 따른다.
- 폼 제출은 관찰된 URL, 브라우저 session, form index, field name으로 제한한다.
- 폼 입력값은 자산 그래프와 다음 모델 문맥에는 넣지 않지만, 재현성을 위해 행동 파라미터와 증거 manifest에는 남는다. 실험용 계정만 사용한다.
- 브라우저의 HTTP와 WebSocket 연결은 최초 target과 같은 호스트만 허용한다.
- 폼 외의 임의 click, 독립 목표 평가, 정보 유출 영수증 검증, 제한형 서비스 차단 실행은 아직 구현하지 않았다.
- 사용할 도구가 `doctor`에서 비활성 상태면 모델 capability 목록에서도 빠진다.
