# 分析題（由你負責）

> 依照分工，**實作由 AI 完成，方向與分析由你完成**。這份文件裡的題目就是「你的部分」，
> 也是書審最需要的內容。用自己的話回答，不用很長，每題 3–5 句即可。答案可以直接寫在每題下面。

---

## 一、實驗 01（Windows 路徑繞過）

先看 [experiments/results/01_results.md](../experiments/results/01_results.md)。

1. 天真字串比對漏掉了 4 種手法。你覺得哪一種**在真實世界最危險**？為什麼？
   （提示：想想哪一種最不容易被人發現、哪一種 agent 最可能「自然地」用到）

2. 「結尾加點 `id_rsa.`」這次被天真比對擋下，是因為字串裡剛好還有 `id_rsa`。
   如果規則改成「檔名**完全等於** `id_rsa` 才擋」，結果會怎樣？這說明了什麼？

3. ADS 那一列：Python 讀得到，但 `cmd type` 讀不到。這代表「用什麼工具讀」會影響攻擊是否成立。
   這對防護工具的設計有什麼啟示？

## 二、Hook 設定陷阱

看 [README.md](../README.md) 的「Hook 設定陷阱」表格。

4. 6 個陷阱中，你認為**最嚴重**的是哪一個？為什麼？

5. 陷阱 3（`python -m` 被 repo 劫持）有自動化測試證明（`tests/test_hook.py` 的
   `test_repo_can_hijack_hook_without_isolated_mode`）。用一般人聽得懂的話，解釋這個攻擊怎麼發生。

6. 陷阱 2 說「hook 出錯時預設不阻擋」。你覺得 Claude Code 為什麼這樣設計？這個設計的好處和壞處各是什麼？

## 三、Benchmark 的意義與限制

看 [benchmarks/results.md](../benchmarks/results.md)。

7. 97 題全對，但題目是我們自己出的。這個 100% 能證明什麼？**不能**證明什麼？

8. 如果要讓結果更有說服力，你會怎麼改進評測方法？（例如：誰來出題、用什麼資料）

## 四、方向決定（下一步）

9. 實驗 02 要拿同一批手法測試現有工具。下面選 2–3 個你想測的，並說明理由：
   - CloneGuard（Claude Code hook，PyPI 可安裝）
   - Doberman（MCP proxy / hook，fail-closed）
   - Prismor（支援 Claude Code、Codex、Cursor）
   - Prempti（CNCF，Falco 風格規則）

10. 如果測出某個工具擋不住某個手法，你打算怎麼處理？（提示：負責任揭露 responsible disclosure 是什麼？）

## 五、反思（書審最加分的部分）

11. 這個專案做到一半時，我們發現「再做一個防火牆」已經有很多人做了，於是改成「找出問題 + 評測」。
    你怎麼看這個轉向？

12. 這個專案讓你對「AI 安全」的看法有什麼改變？

---

寫完後告訴我，我會幫你把答案整理成書審用的 1 頁摘要（保留你的原意與用詞）。
