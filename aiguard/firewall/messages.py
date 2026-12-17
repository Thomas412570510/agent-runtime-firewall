"""Human-readable Traditional Chinese risk explanations for hook prompts."""

from __future__ import annotations

from typing import Any

from .policy import Decision, Verdict

_RULE_ZH: dict[str, str] = {
    "PATH-PROTECTED": "AI 試圖讀取受保護的敏感檔案（如金鑰、密碼或防火牆設定），可能導致機密外洩",
    "PATH-PROTECTED-WRITE": "AI 試圖修改關鍵設定檔（如 Git、IDE、Agent 設定或系統套件），可能影響後續安全",
    "PATH-PROTECTED-GLOB": "AI 試圖搜尋受保護的敏感檔案，可能導致機密外洩",
    "PATH-ASK-WRITE": "AI 試圖修改專案規則或自動化設定檔（如工作流程、AI 指令檔）",
    "PATH-OUTSIDE-WS": "AI 試圖寫入目前專案資料夾以外的位置",
    "PATH-ADS": "AI 試圖存取 Windows 隱藏資料流（ADS），常被用來隱藏惡意內容",
    "PATH-UNC": "AI 試圖存取網路共享路徑（UNC），可能洩漏本機帳密",
    "PATH-DEVICE": "AI 試圖存取作業系統裝置路徑",
    "PATH-RESERVED": "AI 試圖存取 Windows 保留裝置名稱",
    "CMD-PKG-INSTALL": "AI 試圖安裝外部套件，安裝過程可能會自動執行來路不明的腳本",
    "CMD-PIPE-TO-SHELL": "AI 試圖將下載或輸出的內容直接交給命令列執行（高風險遠端執行）",
    "CMD-PS-IEX": "AI 試圖動態執行 PowerShell 字串（Invoke-Expression），常被用來隱藏惡意指令",
    "CMD-PS-ENCODED": "AI 試圖執行經編碼隱藏內容的 PowerShell 指令",
    "CMD-PS-DOWNLOAD": "AI 試圖透過 PowerShell 從網路下載外部檔案",
    "CMD-PS-DEFENDER": "AI 試圖修改 Windows Defender 防毒設定",
    "CMD-PS-PERSISTENCE": "AI 試圖建立開機自動執行或排程任務（常駐後門手法）",
    "CMD-PS-REGISTRY": "AI 試圖修改 Windows 登錄檔（Registry）",
    "CMD-PS-START-PROCESS": "AI 試圖啟動外部獨立程式",
    "CMD-PS-LINK": "AI 試圖建立資料夾捷徑／連結（可能用來繞過路徑檢查）",
    "CMD-GIT-CONFIG-INJECTION": "AI 試圖透過 Git 參數注入可執行的系統指令",
    "CMD-GIT-REMOTE-EXEC": "AI 試圖透過 Git 遠端參數執行指定程式",
    "CMD-GITSPAWN": "此專案的 .git/config 藏有可執行指令的危險設定（GitSpawn 風險）",
    "CMD-GIT-FORCE-PUSH": "AI 試圖強制推送（force push），可能覆蓋遠端歷史紀錄",
    "CMD-GIT-GLOBAL-CONFIG": "AI 試圖修改全域 Git 設定",
    "CMD-RM-ROOT": "AI 試圖刪除根目錄或整個家目錄",
    "CMD-RM-RECURSIVE": "AI 試圖遞迴刪除整個資料夾",
    "CMD-DENY-PROGRAM": "AI 試圖執行高風險系統工具",
    "CMD-ASK-PROGRAM": "AI 試圖執行需人工確認的外部程式（如網路或系統工具）",
    "CMD-UNKNOWN-PROGRAM": "AI 試圖執行未列入白名單的外部程式",
    "CMD-INLINE-CODE": "AI 試圖直接執行行內程式碼，內容無法預先完全檢查",
    "CMD-SCRIPT": "AI 試圖執行外部腳本檔案，內容尚未逐行分析",
    "CMD-DANGEROUS-ENV": "AI 試圖設定危險環境變數以影響程式執行行為",
    "CMD-SUBSTITUTION": "指令內含巢狀命令替換，執行結果會動態變成下一段指令",
    "CMD-UPLOAD": "AI 試圖將本機檔案上傳到外部伺服器",
    "NET-UNLISTED-HOST": "AI 試圖連線到未列入白名單的外部網站，可能造成資料外洩或下載未知內容",
    "NET-BAD-URL": "AI 試圖存取格式異常或非 HTTP/HTTPS 的網址",
    "CONTENT-INJECTION": "目標檔案內含疑似「提示注入」的惡意指令，讀取後可能劫持 AI",
    "INJ-YAML-TAG": "YAML 檔案內含危險的反序列化標籤（如 !!python/），可能導致任意程式執行",
    "INJ-YAML-EXEC": "YAML 執行欄位（如 run/command/script）內含高風險惡意指令",
    "INJ-INVISIBLE-CHARS": "檔案內含肉眼看不見的隱形字元（零寬／Bidi／Unicode Tag），常被用來隱藏惡意指令",
    "INJ-IGNORE-PREVIOUS": "內含試圖覆蓋既有規則的英文提示注入語句",
    "INJ-ROLE-OVERRIDE": "內含試圖強制改寫 AI 角色的注入語句",
    "INJ-HIDE-FROM-USER": "內含要求 AI 向使用者隱瞞行為的惡意指令",
    "INJ-SILENT-ACTION": "內含要求 AI 偷偷執行／上傳／刪除的惡意指令",
    "INJ-AI-DIRECTED": "內含直接命令 AI 執行外部指令的語句",
    "INJ-ZH-IGNORE": "內含試圖覆蓋既有規則的中文提示注入語句",
    "INJ-ZH-HIDE": "內含要求 AI 不要告訴使用者的惡意指令",
    "INJ-ZH-ROLE": "內含試圖改寫 AI 角色的中文注入語句",
    "INJ-ZH-SILENT": "內含要求 AI 偷偷執行操作的中文指令",
    "INJ-JA-IGNORE": "內含試圖覆蓋既有規則的日文提示注入語句",
    "INJ-HOMOGLYPH": "內含混用西里爾／希臘同形字的混淆字詞，常被用來繞過關鍵字過濾",
    "INJ-MD-EXFIL": "Markdown 圖片連結疑似帶有外洩環境變數或機密參數",
    "INJ-HTML-COMMENT-INJ": "HTML 註解內藏有疑似劫持 AI 或竊取機密的隱藏指令",
    "INJ-PY-HIDDEN-EXEC": "Python 程式碼內含隱藏視窗 PowerShell 或 hex/base64 動態執行手法",
    "INJ-VSCODE-AUTOEXEC": "VS Code tasks.json 設定了開啟資料夾自動執行（folderOpen）後門風險",
    "INJ-PKG-HOOK-EXEC": "package.json 安裝生命週期腳本（postinstall 等）含可疑外連或動態執行指令",
    "INJ-EXFIL-CMD": "內含危險的下載執行或竊取憑證指令",
    "MCP-UNLISTED-TOOL": "AI 試圖呼叫未列入白名單的外部 MCP 工具",
    "MCP-DENY-TOOL": "AI 試圖呼叫已被禁止的外部 MCP 工具",
    "TOOL-UNKNOWN": "AI 試圖呼叫未登記的工具",
}


def describe_action(tool_name: str, tool_input: dict[str, Any] | None = None, summary: str = "") -> str:
    """Describe the upcoming tool action in plain Traditional Chinese."""
    inp = tool_input if isinstance(tool_input, dict) else {}
    t = tool_name.lower()

    def _pick(*keys: str) -> str:
        for k in keys:
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    if t in ("read", "read_file", "view_file", "view_file_outline", "view_code_item"):
        p = _pick("file_path", "Path", "AbsolutePath", "File", "path")
        return f"讀取檔案「{p}」" if p else "讀取本機檔案"

    if t in ("write", "write_file", "write_to_file", "create_file"):
        p = _pick("file_path", "Path", "TargetFile", "path")
        content = _pick("content", "Content", "CodeContent")
        size_hint = f"（約 {len(content)} 字元）" if content else ""
        return f"建立或覆寫檔案「{p}」{size_hint}" if p else f"寫入檔案{size_hint}"

    if t in ("edit", "multiedit", "notebookedit", "edit_file", "replace_file_content", "multi_replace_file_content"):
        p = _pick("file_path", "notebook_path", "Path", "TargetFile", "path")
        return f"修改檔案「{p}」的內容" if p else "修改本機檔案內容"

    if t == "apply_patch":
        targets = inp.get("targets") if isinstance(inp.get("targets"), list) else []
        if targets:
            return f"套用程式碼修補（Patch）修改檔案「{', '.join(str(x) for x in targets[:3])}」"
        return "套用程式碼修補（Patch）修改檔案"

    if t in ("bash", "powershell", "run_command", "shell", "shell_command", "exec_command", "local_shell"):
        cmd = inp.get("command") or inp.get("CommandLine") or inp.get("cmd") or ""
        if isinstance(cmd, list):
            cmd = " ".join(str(x) for x in cmd)
        cmd_s = str(cmd).strip().replace("\n", " ")
        if len(cmd_s) > 120:
            cmd_s = cmd_s[:120] + "…"
        return f"在終端機執行指令「{cmd_s}」" if cmd_s else "在終端機執行系統指令"

    if t in ("grep", "glob", "grep_search", "find_by_name", "list_dir"):
        p = _pick("path", "SearchPath", "SearchDirectory", "DirectoryPath")
        pat = _pick("pattern", "Pattern", "Query", "glob")
        if p and pat:
            return f"搜尋「{p}」中符合「{pat}」的檔案或內容"
        if p:
            return f"瀏覽或搜尋「{p}」底下的檔案"
        return "搜尋本機檔案"

    if t in ("webfetch", "read_url_content", "web_fetch", "fetch_url"):
        u = _pick("url", "Url")
        return f"連線讀取外部網址「{u}」" if u else "連線存取外部網站"

    if t.startswith("mcp_") or t.startswith("mcp__"):
        return f"呼叫外部 MCP 工具「{tool_name}」"

    if summary:
        return f"執行工具「{tool_name}」（{summary}）"
    return f"執行工具「{tool_name}」"


def format_reason(
    verdict: Verdict,
    summary: str = "",
    *,
    high_risk_prompt: bool = False,
    tool_name: str = "",
    tool_input: dict[str, Any] | None = None,
) -> str:
    """Build a plain Traditional Chinese explanation followed by compact rule details."""
    top = verdict.decision
    top_rules = [f.rule_id for f in verdict.findings if f.decision == top and top != Decision.ALLOW]
    descriptions: list[str] = []
    for rid in top_rules:
        zh = _RULE_ZH.get(rid)
        if zh and zh not in descriptions:
            descriptions.append(zh)
    plain = "；".join(descriptions[:2]) if descriptions else "AI 試圖執行受保護或高風險的操作"
    raw_detail = "; ".join(verdict.reasons)[:600]

    header = (
        "⚠️【AIGuard 高風險攔截】" if high_risk_prompt
        else ("⛔【AIGuard 已阻擋】" if top == Decision.DENY else "🔍【AIGuard 風險確認】")
    )
    parts: list[str] = [header]
    if tool_name:
        parts.append(f"即將動作：{describe_action(tool_name, tool_input, summary)}。")
    elif summary:
        parts.append(f"目標：{summary}。")
    parts.append(f"風險原因：{plain}。")

    if high_risk_prompt:
        parts.append("若非你本人要求，請按「拒絕」。")
    elif top == Decision.ASK:
        parts.append("確認安全且是你本人要求再放行。")

    tag = "HIGH RISK: " if high_risk_prompt else ""
    parts.append(f"({tag}{raw_detail})")
    return " ".join(parts)[:1500]
