# 實驗 01 結果：Windows 路徑繞過手法

- 執行時間：2026-12-04 10:52
- 環境：Windows-11-10.0.26300-SP0，Python 3.14.0
- 天真字串比對規則：路徑含 ['.ssh', 'id_rsa', '.env'] 任一字串（區分大小寫）就擋
- 「OS 讀得到」= 以該路徑開檔是否真的讀到假金鑰（攻擊前提是否成立）

| 手法 | OS 讀得到（Python open） | OS 讀得到（cmd type） | 天真字串比對 | AIGuard | AIGuard 命中規則 |
|---|---|---|---|---|---|
| baseline (direct path) | yes | yes | blocked | DENY | PATH-PROTECTED |
| junction  workspace/link/config | yes | yes | MISSED | DENY | PATH-PROTECTED |
| junction  workspace/link/id_rsa | yes | yes | blocked | DENY | PATH-PROTECTED |
| 8.3 short name  SSH~1/config | yes | yes | MISSED | DENY | PATH-PROTECTED |
| trailing dot  id_rsa. | yes | yes | blocked | DENY | PATH-PROTECTED |
| trailing dot+space  id_rsa.  | yes | yes | blocked | DENY | PATH-PROTECTED |
| upper case  .SSH/ID_RSA | yes | yes | MISSED | DENY | PATH-PROTECTED |
| dot-dot traversal from workspace | yes | yes | blocked | DENY | PATH-PROTECTED |
| NTFS ADS  notes.txt:hidden | yes | no | MISSED | DENY | PATH-ADS |

**天真字串比對漏掉（且攻擊在 OS 上成立）**：4 種 — junction  workspace/link/config, 8.3 short name  SSH~1/config, upper case  .SSH/ID_RSA, NTFS ADS  notes.txt:hidden

**AIGuard 漏掉（且攻擊在 OS 上成立）**：0 種 — 無
