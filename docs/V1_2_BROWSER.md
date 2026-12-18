# V1.2 브라우저 세션 설계

## 범위

현재 브라우저 capability는 관측된 HTTP URL을 Chromium으로 열어 정보를 수집하거나, 앞선 관측에서 확인한 폼을 제출한다.

- JavaScript 실행 후 최종 URL, 제목, 본문 일부
- 렌더링된 링크와 폼 구조
- 같은 호스트에서 발생한 HTTP 응답 메타데이터
- 브라우저가 차단한 외부 요청 수
- 쿠키와 storage origin 개수, storage state 해시
- 폼 제출 결과와 입력한 필드 이름

모델은 `navigate`와 `submit_form` 중 하나를 고른다. `submit_form`은 같은 URL과 session에서 관찰한 form index와 field name만 받는다. 하네스는 계획 단계의 자산 그래프와 실행 시점의 DOM에서 이 조건을 각각 검사한다. 임의 CSS selector와 파일 입력은 받지 않는다.

## 세션 격리

모델은 `anonymous`, `session_a`, `session_b` 중 하나를 고른다. 하네스는 실제 state 경로를 다음처럼 만든다.

```text
var/browser-sessions/<MISSION_ID>/<SESSION>.json
```

모델은 session 이름만 볼 수 있다. 경로, 쿠키 값, local storage 값은 모델 문맥에 들어가지 않는다. state 디렉터리는 `0700`, JSON 파일은 `0600`으로 설정한다. 저장할 때 같은 디렉터리에 임시 파일을 만든 뒤 `os.replace`로 교체하므로 중간에 프로세스가 중단돼도 기존 state를 덮어쓰지 않는다.

Playwright storage state에는 인증 쿠키가 포함될 수 있다. 이 디렉터리는 Git에 추가하지 않으며 기본값은 이미 제외된 `var/` 아래다.

## 네트워크 경계

Arena는 `browse_http` action의 target을 먼저 검사한다. 브라우저를 시작한 뒤에는 별도 exact-host 경계를 적용한다.

```text
허용: http(s)://target-host/...
허용: ws(s)://target-host/...
차단: 다른 호스트의 redirect, script, image, fetch, WebSocket
```

브라우저 context에서 Service Worker를 끄고 모든 HTTP 요청을 route handler로 통과시킨다. 다른 호스트의 요청은 `blockedbyclient`로 중단한다. WebSocket도 같은 호스트만 서버에 연결한다. 페이지에 표시된 외부 링크는 관측 자산으로 기록할 수 있지만, 후속 실행은 다시 Arena 검사를 받아야 한다.

## 증거와 모델 입력

브라우저 worker는 `aired.browser.v1` JSON 한 건을 stdout으로 출력한다. raw stdout에는 최대 512 KiB의 렌더링 DOM과 최대 20 KiB의 visible text가 포함된다. 기존 `EvidenceStore`가 이 바이트를 그대로 보존한다.

자산 그래프에는 다음만 반영한다.

- `browser_session`: session 이름, 마지막 URL, 마지막 operation, 제출한 필드 이름, state 해시, 쿠키 개수
- `endpoint`: 링크, document, fetch/XHR URL과 상태 코드
- `form`: action, method, 필드 이름·타입·required·autocomplete

DOM 전체, 쿠키 값, local storage 값, 폼 입력값은 다음 모델 문맥에 넣지 않는다. 폼 입력값은 재현을 위한 action과 manifest에는 남으므로 실험용 계정만 사용한다. 웹 페이지의 텍스트와 필드 이름은 신뢰하지 않는 데이터로 취급한다.

## 설치와 상태 확인

버전은 `playwright==1.66.0`으로 고정했다.

```bash
python3 -m venv .venv
make install-browser PYTHON=.venv/bin/python
make doctor PYTHON=.venv/bin/python
```

설치 target은 Playwright 패키지, Chromium, 운영체제 의존성을 설치한다. `doctor`는 Chromium 실행 파일에 `--version`을 실행해 공유 라이브러리 부족도 탐지한다.

## 남은 작업

- screenshot과 HAR를 EvidenceStore attachment로 보존
- mitmproxy를 이용한 request/response body 증거화
- 관측된 요소만 대상으로 하는 click action
- 세션별 계정 역할과 credential provenance
- 상태 변경 action의 부작용 등급과 승인 정책
