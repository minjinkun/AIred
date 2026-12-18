# AIred

가상 쇼핑몰 Cyber Range에서 목표만 전달받아 정찰을 시작하는 자율 공격 에이전트다. 현재 V1은 실행 기반과 자산 발견 루프를 구현한다. 공격 가설과 브라우저 자동화는 다음 버전에서 이 기반 위에 추가한다.

## 현재 동작

```text
목표 + Arena 정책
→ Planner가 정찰 행동 선택
→ 범위 및 예산 검사
→ nmap 또는 httpx 실행
→ 원본 stdout/stderr 저장
→ 결과를 ObservationEvent로 변환
→ SQLite 자산 그래프 갱신
```

모델에는 `정보 탈취` 같은 목표만 전달한다. `seed`와 `scope`는 모델 입력이 아니라 Arena가 제공하고 강제하는 실행 설정이다.

## 실행

Python 3.12 이상이 필요하다. 패키지 설치 없이도 실행할 수 있다.

```bash
cd /home/v4nity/AIred
make test

PYTHONPATH=src python3 -m offensive_agent doctor

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --artifacts var/artifacts \
  init --objective 정보_탈취 \
  --seed 192.0.2.0/24 --scope 192.0.2.0/24
```

`init`이 출력한 mission ID로 한 단계 또는 여러 단계를 실행한다.

```bash
PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --artifacts var/artifacts \
  step --mission <MISSION_ID>

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --artifacts var/artifacts \
  run --mission <MISSION_ID> --max-steps 10

PYTHONPATH=src python3 -m offensive_agent \
  --db var/state.db --artifacts var/artifacts \
  status --mission <MISSION_ID>
```

실제 실행에는 ProjectDiscovery의 `httpx`와 `nmap`이 PATH에 있어야 한다. `doctor`에서 설치 상태를 확인한다.

## 디렉터리

- `src/offensive_agent/models.py`: 임무, 정책, 행동, 이벤트 계약
- `src/offensive_agent/storage.py`: SQLite 이벤트 저장소와 자산 그래프 projection
- `src/offensive_agent/scope.py`: 대상 범위 및 실행 예산 검사
- `src/offensive_agent/evidence.py`: 원본 출력과 manifest 저장
- `src/offensive_agent/adapters/`: 외부 보안 도구 어댑터
- `src/offensive_agent/planner.py`: 결정론적 정찰 frontier
- `src/offensive_agent/engine.py`: 한 단계의 상태 전이
- `docs/V1_DESIGN.md`: V1 설계와 다음 확장 지점

## 안전한 검증

테스트는 외부 호스트에 접속하지 않는다. fixture와 임시 실행 파일만 사용한다. 실제 랩 실행 전에는 Arena의 `scope`와 요청 예산을 명시해야 하며, 실행기는 범위 밖 대상을 거부한다.
