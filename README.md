# 보안관제Lite — 간단 버전 1.2

현재 PC의 통신을 보고 **정상 / 주의**로 표시하는 작은 Windows 졸업작품입니다.

## 사용법

GitHub 저장소는 소스코드를 제공합니다. 아래 **소스 실행 및 테스트** 절을 따라 실행하거나 **실행 파일 만들기** 절로 EXE를 만들 수 있습니다.

배포 ZIP을 전체 압축 해제하고 `SecurityLiteSimple.exe`를 실행합니다. `_internal` 폴더도 그대로 두세요.

1. **모니터링 시작**을 누릅니다.
2. PC 전체 송신·수신 속도와 현재 TCP 연결을 확인합니다.
3. 주의로 표시된 통신의 이유를 확인합니다.
4. **모니터링 중지**를 누르면 마지막 목록을 유지합니다.
5. **로그 초기화**를 누르면 화면의 연결과 최초 관측 시각이 지워집니다. 모니터링 중에는 다음 수집 때 아직 열려 있는 연결도 새 시각으로 표시됩니다.

한 창에서 **TCP 연결**과 **HTTP 요청**을 확인할 수 있습니다. 모니터링을 시작하면 수집을 시작하며, 수집한 목록은 실행 중인 앱에서만 유지합니다.

## 무엇을 확인하나요?

| 표시 | 뜻 |
|---|---|
| 송신·수신 KB/s | PC 전체 네트워크의 약 2초 간 평균 사용량 |
| 프로그램 (PID) | 연결을 사용하는 프로그램 이름과 프로세스 번호 |
| 내 PC / 상대 주소 | TCP 연결의 IP와 포트 |
| 최초 관측 시각 | 모니터가 현재 연결을 처음 수집한 날짜와 PC의 현지 시각 |
| 연결 상태 | ESTABLISHED는 연결 중, TIME_WAIT는 종료 대기 등 |
| 정상 / 주의 | 아래 단순 규칙의 결과 |

TCP 연결은 양방향으로 데이터를 주고받을 수 있습니다. 상대 주소만으로 송신/수신 방향을 단정하지 않으며, 송수신량은 위의 합계로 표시합니다. UDP 트래픽은 합계 사용량에는 포함되지만 개별 연결 목록에는 표시하지 않습니다. VPN/가상 어댑터 환경에서는 같은 트래픽이 합계에 중복 집계될 수 있습니다.

종료 대기 등으로 소유 프로그램을 알 수 없는 연결은 `소유 프로그램 미상 (?)`으로 표시합니다. 자동 갱신 중에도 선택한 연결이 남아 있으면 선택 상태가 유지됩니다. 중지 후 다시 시작하면 이전 목록을 비우고 새로 수집합니다.

## HTTP 요청 관측

Node.js 26에서 `127.0.0.1:3000`으로 실행하는 로컬 HTTP 서버를 `http_observer.cjs`와 함께 실행하면 **HTTP 요청** 탭에 요청별로 한 줄씩 표시됩니다. 서버가 응답을 보내거나 연결이 종료되면 관측 정보를 `127.0.0.1:47031`의 모니터에 UDP로 전달합니다.

Node.js 서버의 프로젝트 폴더에서 `http_observer.cjs`의 실제 절대 경로를 넣고 서버를 평소 명령으로 시작합니다. 아래는 `npm run dev`를 사용하는 경우입니다.

```powershell
$observer = 'C:/path/to/security-lite/http_observer.cjs'
$env:NODE_OPTIONS = "$env:NODE_OPTIONS --require=`"$observer`""
npm.cmd run dev
```

보안관제 Lite 프로젝트 폴더의 별도 PowerShell에서 다음 명령을 실행하면 HTTP 탭이 열리고 수집이 시작됩니다.

```powershell
.\.venv\Scripts\python.exe main.py --start --http
```

각 행에 요청 시각, 요청자 IP, 메서드, URL 경로와 확장자, 응답 코드와 처리 시간이 표시됩니다. 요청·응답 길이는 `Content-Length`가 있을 때 표시합니다. 쿼리 문자열, 쿠키, `Authorization` 헤더와 요청·응답 본문은 수집하지 않습니다. **로그 초기화**는 HTTP 목록과 패턴 판단에 사용한 관측 기록도 비웁니다.

같은 IP에서 10초 이내에 서로 다른 경로의 거절 응답이 5개 이상 확인되거나, 같은 이름에 서로 다른 확장자를 사용한 경로의 거절 응답이 3개 이상 확인되면 점검 신호가 표시됩니다. 서버가 오류로 응답한 관측 패턴을 뜻하므로 실제 공격 여부에는 추가 확인이 필요합니다.

## TCP 연결 판정 규칙

- FTP/Telnet 포트(21, 23)를 사용하면 **주의**: 평문 통신인지 확인합니다.
- 공인 IP와 파일 공유/원격 데스크톱 포트(445, 3389)로 통신하면 **주의**: 의도한 연결인지 확인합니다.

내 PC 내부 통신은 정상으로 표시합니다. 그 외는 **현재 규칙에 해당하지 않는다**는 의미로 정상입니다. 포트는 실제 서비스를 보장하지 않고, 주의 판정이 공격이라는 뜻도 아닙니다. HTTPS 등 정상 표시된 연결에도 악성 통신이 있을 수 있습니다. 이 프로젝트는 바이러스 백신이나 패킷 내용 기반 침입탐지 프로그램이 아닙니다.

## 작은 프로젝트 구조

```text
main.py          화면, 시작·중지 및 로그 초기화
monitor.py       실제 연결 및 송수신량 수집
http_traffic.py  로컬 HTTP 관측 정보 수신과 점검 신호
http_observer.cjs  Node.js 서버의 HTTP 관측 정보 전달
rules.py         정상/주의 판정 규칙
test_simple.py   핵심 동작 테스트
test_gui.py      시작·중지 및 화면 회귀 테스트
test_http_traffic.py  HTTP 관측 정보와 점검 신호 테스트
build.py         실행 파일 만들기
```

보안관제 화면과 TCP 수집에는 Python, Tkinter, psutil을 사용합니다. HTTP 관측은 Node.js 서버에서 전달한 관측 정보를 사용합니다.

## 소스 실행 및 테스트

Windows Python 3.12 이상(Tkinter 포함)에서 프로젝트 폴더를 엽니다.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
.\.venv\Scripts\python.exe -m unittest -v test_simple
.\.venv\Scripts\python.exe -m unittest -v test_gui
.\.venv\Scripts\python.exe -m unittest -v test_http_traffic
```

실제 GUI와 수집 확인:

```powershell
.\.venv\Scripts\python.exe main.py --smoke-test --report smoke.json
```

스모크 테스트는 PC 내부에 임시 TCP 연결을 만들고 연결 표시와 두 번의 연속 갱신·속도 표시를 확인한 뒤 종료합니다. 인터넷의 다른 서버로 테스트 패킷을 보내지 않습니다. 결과 파일 경로가 잘못되어 저장에 실패해도 창과 테스트 연결을 정리하고 실패 코드로 종료합니다.

실행 파일 만들기(Windows에서):

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller==6.22.3
.\.venv\Scripts\python.exe build.py
```

`dist/SecurityLiteSimple` 폴더 전체가 배포본입니다.
빌드할 때 기본 깃털 아이콘 대신 보안관제Lite 방패 아이콘을 자동으로 만들어 실행 파일에 넣습니다.
HTTP 탭을 사용하려면 Node.js 서버 쪽에서 이 저장소의 `http_observer.cjs`를 별도로 실행 옵션에 지정합니다.

## 한계

2초 사이에 생성·종료된 짧은 TCP 연결은 놓칠 수 있습니다. 프로세스가 종료되었거나 권한이 부족하면 프로그램명이 조회 불가로 표시됩니다. 원격 주소가 없는 대기 소켓은 목록에서 제외합니다. HTTP 관측은 연동한 서버에 한하며 화면에 최근 300개를 유지합니다. 관측 전달이 밀리면 일부 항목이 누락될 수 있습니다.

구현에 사용한 [psutil 공식 네트워크 API](https://psutil.readthedocs.io/stable/#network)를 참고할 수 있습니다.
