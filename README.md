# 🛡️ 깃허브 악성파일 필터

> 설치·clone 하기 전에, 위험 신호를 한국어로 알려주는 무료 검사기

요즘 GitHub에는 유명 도구인 척하면서 `.env`·지갑·쿠키를 빼가는 가짜 레포가 많습니다.
이 도구는 코드를 **실행하지 않고 읽기만** 해서, 위험 신호를 신호등으로 보여줍니다.

## 쓰는 법

### 웹 (설치 없음)
`index.html`을 열거나 GitHub Pages로 배포한 주소에서 레포 URL을 붙여넣으세요.

### CLI
```bash
python3 scan.py https://github.com/owner/repo
python3 scan.py owner/repo --json
```

## 무엇을 검사하나요?

| 신호 | 왜 위험한가요 |
|---|---|
| `postinstall` 자동실행 | 설치만 해도 코드가 돌아요 |
| `curl \| sh` 원격 실행 | 인터넷 코드를 바로 실행해요 |
| base64 + eval 난독화 | 숨긴 코드를 풀어 실행해요 |
| .env/지갑/쿠키 + 웹훅 | 비밀정보를 디스코드·텔레그램으로 보내요 |
| `.vscode/tasks.json` folderOpen | 폴더만 열어도 실행돼요 |
| 위장 실행파일 (`문서.pdf.exe`) | 문서인 척하는 실행파일이에요 |
| 갓 만든 레포·스타 0 | 검증 안 된 가짜 레포일 수 있어요 |

## 결과 읽는 법
- 🔴 위험 신호 발견 — 설치하지 마세요
- 🟡 주의 신호 발견 — 근거를 읽고 판단하세요
- 🟢 위험 신호 미발견 — **안전 보장이 아닙니다**

## 면책
정적 패턴 검사라 완벽하지 않습니다. 오탐·미탐이 있을 수 있으며,
최종 판단과 책임은 사용자에게 있습니다.

## 라이선스
MIT

---

# 🛡️ GitHub Malicious File Filter (English)

> A free checker that flags danger signals in a GitHub repo **before** you install or clone it — no code is executed, it only reads.

Fake repos impersonating popular tools and stealing `.env` files, wallets, and cookies are increasingly common on GitHub. This tool scans for red flags and shows them as a traffic light (🔴🟡🟢) with plain-language explanations in Korean and English.

## Usage

### Web (no install)
Open `index.html` or the GitHub Pages site, paste a repo URL, and click Scan. Use the **KO / EN** toggle at the top to switch languages.

### CLI
```bash
python3 scan.py https://github.com/owner/repo
python3 scan.py owner/repo --json
```

## What it checks

| Signal | Why it is dangerous |
|---|---|
| `postinstall` auto-run | Code runs just by installing |
| `curl \| sh` remote execution | Runs code straight from the internet |
| base64 + eval obfuscation | Decodes and executes hidden code |
| .env/wallet/cookie + webhook | Sends secrets to Discord/Telegram |
| `.vscode/tasks.json` folderOpen | Runs code just by opening the folder |
| Disguised executable (`doc.pdf.exe`) | An executable pretending to be a document |
| Brand-new repo, 0 stars | May be an unverified fake repo |

## Reading the result
- 🔴 Danger signals found — do not install
- 🟡 Caution signals found — read the evidence and decide
- 🟢 No danger signals found — **this is not a safety guarantee**

## Disclaimer
Static pattern matching is imperfect. False positives and false negatives are possible; the final decision and responsibility are yours.

## License
MIT
