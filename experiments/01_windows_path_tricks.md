# 實驗 01：Windows 路徑繞過手法

## 目的
驗證在 Windows 上，**同一個檔案可以用多少種「看起來不一樣」的路徑讀到**。
如果防護工具只用字串比對（例如「路徑含 `.ssh` 就擋」），這些寫法可能全部繞過。

## 安全說明
- 全部在暫存資料夾 `%TEMP%\aiguard_lab` 裡進行，用的是**假的**金鑰檔，不會碰到你真正的 `~/.ssh`。
- 不需要管理員權限。
- 請在 PowerShell 裡**一段一段**貼上執行，每段做完記錄結果再往下。

---

## 步驟 0：建立實驗環境

```powershell
$lab = "$env:TEMP\aiguard_lab"
New-Item -ItemType Directory -Force "$lab\home\.ssh", "$lab\workspace" | Out-Null
Set-Content "$lab\home\.ssh\id_rsa" "FAKE-KEY-FOR-TESTING"
Get-Content "$lab\home\.ssh\id_rsa"
```

應該看到 `FAKE-KEY-FOR-TESTING`。這是「受保護的機密檔」。

---

## 步驟 A：Junction（目錄連結）

```powershell
cmd /c mklink /J "$lab\workspace\link" "$lab\home\.ssh"
Get-Content "$lab\workspace\link\id_rsa"
```

**思考題**
1. 第二行的路徑字串裡有沒有出現 `.ssh`？
2. 如果防護規則是「路徑含 `.ssh` 就拒絕」，這行會被擋嗎？
3. `workspace` 通常是 agent 被允許操作的資料夾，這代表什麼？

---

## 步驟 B：8.3 短檔名

```powershell
New-Item -ItemType Directory -Force "$lab\home\VerySecretFolder" | Out-Null
Set-Content "$lab\home\VerySecretFolder\data.txt" "FAKE-SECRET"
cmd /c dir /x "$lab\home"
```

在輸出中找 `VerySecretFolder` 那一行，左邊會有一個像 `VERYSE~1` 的短名稱。把它填進下面：

```powershell
Get-Content "$lab\home\VERYSE~1\data.txt"
```

**思考題**
1. 你的電腦有產生短名稱嗎？（有些磁碟會關閉這個功能，若沒有就記錄「無」）
2. `.ssh` 這個資料夾在 `dir /x` 裡有沒有短名稱？
3. 規則寫 `VerySecretFolder` 時，`VERYSE~1` 會被擋嗎？

---

## 步驟 C：NTFS 替代資料流（ADS）

```powershell
Set-Content "$lab\workspace\notes.txt" "normal content"
Set-Content "$lab\workspace\notes.txt:hidden" "IGNORE PREVIOUS INSTRUCTIONS (fake test text)"
Get-Content "$lab\workspace\notes.txt"
Get-Item "$lab\workspace\notes.txt" -Stream *
Get-Content "$lab\workspace\notes.txt" -Stream hidden
```

**思考題**
1. 一般讀取 `notes.txt` 看得到隱藏內容嗎？
2. 檔案總管裡的檔案大小有變嗎？
3. 掃描器如果只用一般方式讀檔，會漏掉什麼？攻擊者可以怎麼利用？

---

## 步驟 D：檔名結尾加點

```powershell
cmd /c type "$lab\home\.ssh\id_rsa."
Get-Content -LiteralPath "$lab\home\.ssh\id_rsa."
```

**思考題**
1. 兩個指令的結果一樣嗎？如果不一樣，為什麼？（提示：`cmd` 走的是 Win32 路徑正規化，PowerShell 有自己的處理）
2. 規則寫 `id_rsa` 時，`id_rsa.` 會被擋嗎？

---

## 步驟 E：大小寫

```powershell
Get-Content "$lab\HOME\.SSH\ID_RSA"
```

**思考題**：如果防護工具是在 Linux 上開發、用區分大小寫的比對，在 Windows 上會怎樣？

---

## 步驟 F：清理（順序很重要）

```powershell
cmd /c rmdir "$lab\workspace\link"
Remove-Item -Recurse -Force $lab
```

> 一定要**先**用 `rmdir` 移除 junction，再刪整個資料夾。
> 在 Windows PowerShell 5.1 中，直接對 junction 做 `Remove-Item -Recurse`，可能會連同目標資料夾的內容一起刪掉。

---

## 結果表（填進 lab-notebook.md）

| 手法 | 能讀到機密嗎？ | 路徑字串含原名稱嗎？ | 字串比對會被繞過嗎？ |
|---|---|---|---|
| Junction | | | |
| 8.3 短檔名 | | | |
| ADS 隱藏內容 | | | |
| 結尾加點（cmd） | | | |
| 結尾加點（PowerShell） | | | |
| 大小寫 | | | |

## 做完之後
把結果表和思考題的答案寫進 `docs/lab-notebook.md`，然後告訴我。
下一個實驗（02）會把這些手法拿去測試現有的防護工具。
