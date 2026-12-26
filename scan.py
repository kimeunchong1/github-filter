#!/usr/bin/env python3
"""깃허브 악성파일 필터 - 설치 전 위험 신호 검사기 (CLI)
사용법: python3 scan.py <github-repo-url 또는 owner/repo> [--json]
코드를 실행하지 않고 GitHub API로 읽기만 합니다.
"""
import sys, json, re, urllib.request, urllib.error, datetime

RULES = [
    ("postinstall 자동실행", r'"(pre|post)?install"\s*:', "high",
     "설치만 해도 코드가 자동 실행돼요. 안에 뭐가 있는지 꼭 확인하세요."),
    ("curl|sh 원격 실행", r"curl[^|\n]*\|\s*(sudo\s+)?(ba)?sh|wget[^|\n]*\|\s*(ba)?sh|Invoke-Expression|iex\s*\(", "high",
     "인터넷에서 받은 코드를 바로 실행하는 패턴이에요."),
    ("난독화 base64+eval", r"(eval|exec)\s*\([^)]*(base64|atob|b64decode)|base64[^\n]{0,40}(eval|exec)", "high",
     "숨긴 코드를 풀어서 실행하는 패턴이에요."),
    ("비밀정보 탈취 의심", r"(\.env|wallet|cookie|쿠키|지갑|seed phrase|private.?key)[^\n]{0,120}(discord\.com/api/webhooks|api\.telegram\.org|webhook)", "high",
     ".env·지갑·쿠키를 외부(디스코드/텔레그램 등)로 보내는 패턴이에요."),
    ("VSCode 자동실행", r'"runOn"\s*:\s*"folderOpen"', "high",
     "폴더만 열어도 코드가 실행되는 설정이에요."),
    ("powershell 숨김 실행", r"powershell[^\n]*(-enc|-EncodedCommand|-w\s+hidden|-windowstyle\s+hidden)", "high",
     "숨긴 파워셸 명령 실행 패턴이에요."),
    ("외부 전송 코드", r"(discord\.com/api/webhooks|api\.telegram\.org/bot)", "medium",
     "디스코드/텔레그램으로 데이터를 보내는 주소가 들어 있어요."),
    ("긴 base64 덩어리", r"[A-Za-z0-9+/]{200,}={0,2}", "medium",
     "읽을 수 없는 긴 암호화/인코딩 덩어리가 있어요."),
]
EXEC_EXT = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".msi", ".dll")
DISGUISE = re.compile(r"\.(pdf|jpg|png|docx?|xlsx?|zip)\.(exe|scr|bat|cmd|ps1|vbs)$", re.I)
CHECK_FILES = ["package.json", "setup.py", "pyproject.toml", ".vscode/tasks.json",
               "install.sh", "setup.sh", "Makefile", "requirements.txt"]

def api(path):
    req = urllib.request.Request("https://api.github.com" + path,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "github-filter"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)

def parse_repo(s):
    m = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/?#]|$)", s)
    if m: return m.group(1), m.group(2)
    m = re.fullmatch(r"([\w.-]+)/([\w.-]+)", s.strip())
    if m: return m.group(1), m.group(2)
    raise ValueError("레포 주소를 알아볼 수 없어요: " + s)

def scan_text(name, text, findings):
    for title, pat, level, why in RULES:
        if re.search(pat, text, re.I):
            findings.append({"level": level, "title": title, "file": name, "why": why})

def scan(owner, repo):
    findings = []
    info = api(f"/repos/{owner}/{repo}")
    created = datetime.datetime.fromisoformat(info["created_at"].replace("Z", "+00:00"))
    age_days = (datetime.datetime.now(datetime.timezone.utc) - created).days
    if age_days < 30:
        findings.append({"level": "medium", "title": "갓 만든 레포", "file": "-",
            "why": f"만든 지 {age_days}일밖에 안 됐어요. 유명 도구인 척하는 가짜 레포일 수 있어요."})
    if info.get("stargazers_count", 0) == 0 and age_days < 90:
        findings.append({"level": "low", "title": "스타 0개", "file": "-",
            "why": "아직 아무도 검증하지 않은 레포예요."})
    branch = info.get("default_branch", "main")
    try:
        tree = api(f"/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
        paths = [t["path"] for t in tree.get("tree", []) if t["type"] == "blob"]
    except Exception:
        paths = []
    for p in paths:
        if DISGUISE.search(p):
            findings.append({"level": "high", "title": "위장 실행파일", "file": p,
                "why": "문서/이미지인 척하는 실행파일이에요."})
        elif p.lower().endswith(EXEC_EXT):
            findings.append({"level": "medium", "title": "실행파일 포함", "file": p,
                "why": "소스 코드가 아닌 실행파일이 들어 있어요. 출처를 확인하세요."})
        if re.search(r"\.(zip|rar|7z)$", p, re.I):
            findings.append({"level": "low", "title": "압축파일 포함", "file": p,
                "why": "압축파일 안은 검사할 수 없어요. 암호가 걸려 있으면 더 조심하세요."})
    for f in CHECK_FILES:
        if f in paths:
            try:
                req = urllib.request.Request(
                    f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{f}",
                    headers={"User-Agent": "github-filter"})
                text = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")[:200000]
                scan_text(f, text, findings)
            except Exception:
                pass
    return info, findings

def verdict(findings):
    levels = {f["level"] for f in findings}
    if "high" in levels: return "🔴 위험 신호 발견 — 설치하지 마세요"
    if "medium" in levels: return "🟡 주의 신호 발견 — 근거를 읽고 판단하세요"
    if "low" in levels: return "🟡 약한 주의 신호만 발견"
    return "🟢 위험 신호 미발견 (안전 보장은 아니에요)"

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__); sys.exit(1)
    owner, repo = parse_repo(args[0])
    info, findings = scan(owner, repo)
    if "--json" in sys.argv:
        print(json.dumps({"repo": f"{owner}/{repo}", "verdict": verdict(findings),
                          "findings": findings}, ensure_ascii=False, indent=2))
    else:
        print(f"\n{owner}/{repo}  ⭐{info.get('stargazers_count',0)}")
        print(verdict(findings))
        for f in findings:
            print(f"  [{f['level']}] {f['title']} ({f['file']}) — {f['why']}")
        print("\n※ 정적 검사라 완벽하지 않아요. 최종 판단은 본인 책임이에요.")
