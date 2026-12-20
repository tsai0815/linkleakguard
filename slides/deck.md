---
marp: true
theme: default
paginate: true
headingDivider: 2
citation-style: ieee
bibliography: |
  @inproceedings{leakylinks, title={LeakyLinks: Measuring the Security and Privacy Risks of URL Scanning Services},
    author={Mustafa, Muhammad and others}, booktitle={IEEE Symposium on Security and Privacy (S\&P)}, year={2026},
    url={https://swag.cispa.saarland/papers/mustafa2026leakylinks.pdf}}
  @misc{silentspill, title={The Silent Spill: Measuring Sensitive Data Leaks Across Public URL Repositories},
    author={{arXiv 2602.21826}}, year={2026}, url={https://arxiv.org/abs/2602.21826}}
  @misc{thn2022, title={Experts Find urlscan Security Scanner Inadvertently Leaking Sensitive URLs},
    author={{The Hacker News}}, year={2022}, url={https://thehackernews.com/2022/11/experts-find-urlscan-security-scanner.html}}
  @misc{urlscanpricing, title={Commercial Plans}, author={{urlscan.io}}, year={2026}, url={https://urlscan.io/pricing/}}
  @misc{urlscanabout, title={Company: About}, author={{urlscan.io}}, year={2026}, url={https://urlscan.io/about/}}
  @misc{urlscanblog, title={Scan Visibility Best Practices}, author={{urlscan.io}}, year={2022},
    url={https://urlscan.io/blog/2022/07/27/scan-visibility-best-practices/}}
  @misc{cfscanner, title={URL Scanner API: Create URL Scan}, author={{Cloudflare}}, year={2026},
    url={https://developers.cloudflare.com/api/resources/url_scanner/subresources/scans/methods/create/}}
  @misc{mordorsoar, title={Security Orchestration, Automation and Response Market}, author={{Mordor Intelligence}},
    year={2025}, url={https://www.mordorintelligence.com/industry-reports/security-orchestration-automation-and-response-market}}
  @misc{mordoremail, title={Email Security Market}, author={{Mordor Intelligence}}, year={2025},
    url={https://www.mordorintelligence.com/industry-reports/email-security-market}}
---

<style>
section a { overflow-wrap: anywhere; }
.references .csl-entry { font-size: 11pt !important; margin-bottom: 4px; } .references a { word-break: break-all; }
section table :is(th, td) { padding: 6px 12px; line-height: 1.35; }
section { --serif: 'Slide Arrows', 'Noto Sans TC', 'Microsoft JhengHei', sans-serif !important; --body-size: 16pt !important; --table-size: 14pt !important; --code-size: 13pt !important; }
</style>

# LinkLeak Guard

防止 URL 掃描服務外洩敏感連結
PPC Final Project · 第九組 · 2026/12/21

## 動機
### 有些網址本身就是鑰匙，而資安工具每天把它們公開

<!-- _layout: middle -->

```text {.no-lines}
https://shop.example/reset-password?token=8f3a9c2e71b4d06a5e...
```

- 重設密碼、文件分享、免密登入：**拿到網址就能進門**，網站不再確認身分
- 資安工具自動把信中網址送去 urlscan.io 掃描，每天約 **300 萬次**[@urlscanabout]
- 免費額度 Public 是 Private 的 **100 倍**[@urlscanpricing] → 很多流程直接設成公開

## 動機
### 這不是假設：頂會論文在公開紀錄中找到 4,417 條外洩連結

<!-- _layout: middle -->

| 2.29M | 4,417 | 97% | 有人來撿 |
| :-: | :-: | :-: | :-: |
| 公開掃描紀錄中的網址 | 能存取個資的連結 | 分類精確度 | 誘餌連結被陌生 IP 打開 |

{.plain}

<style scoped>table { font-size: 15px; } thead th { font-size: 34px; background: none; color: #b45309; }</style>

[LeakyLinks, IEEE S&P 2026 [@leakylinks]；2022 年也有 DocuSign 合約因 SOAR 設定錯誤外洩[@thn2022]]{.faint}

## 問題
### 攻擊情境：四步接管帳號，受害者什麼都沒做錯

<!-- _layout: middle -->

```dot
digraph G {
  rankdir=TB; bgcolor="transparent"; nodesep=2.6; ranksep=1.0;
  node [shape=box, style="rounded,filled", fontname="Noto Sans TC", fontsize=16, fillcolor="#f3f4f6", color="#9ca3af", margin="0.3,0.14", width=2.2];
  edge [fontname="Noto Sans TC", fontsize=14, color="#6b7280", penwidth=1.4];
  A [label="攻擊者", fillcolor="#fee2e2", color="#dc2626"];
  W [label="網站（電商／SaaS）"];
  C [label="受害者公司\n郵件閘道＋SOAR"];
  U [label="urlscan.io 公開紀錄", fillcolor="#fef3c7", color="#d97706"];
  {rank=same; A; W;} {rank=same; U; C;}
  A -> W [label="  ① 用受害者 email 按「忘記密碼」  "];
  W -> C [label=<<table border="0" cellpadding="0"><tr><td width="120" align="left">② 寄出重設信</td></tr></table>>];
  U -> C [dir=back, label="  ③ 自動以 Public 送審  ", color="#d97706", fontcolor="#b45309"];
  A -> U [dir=back, label=<<table border="0" cellpadding="0"><tr><td width="170" align="left" balign="left">④ 搜尋 domain:網站<br/>拿到連結、改密碼</td></tr></table>>, color="#dc2626", fontcolor="#b91c1c"];
}
```

- 研究只**量測**了問題；urlscan 官方的對策是「請使用者把可見度設對」[@urlscanblog]

## 目的
### 三個目標，每個都有量得到的指標

<!-- _layout: middle -->

| 目標 | 做法 | PoC 實測 |
| :-- | :-- | --: |
| **鑰匙不外流**，不靠人記得設定 | 閘道擋在送審路徑上，強制執行政策 | 召回率 99.7% |
| **不犧牲社群威脅情資** | 只處理含鑰匙的網址，其餘照常公開 | 誤攔率 0.3% |
| **外流了也能止血** | 監控公開紀錄，驗證後作廢 token | 數秒內告警 |
| **不拖慢自動化** | 規則先判斷，只有不確定的才問 LLM | 規則 < 0.1 ms |

## 解法
### LinkLeak Guard：送出前攔下鑰匙，外流後立刻作廢

<!-- _layout: middle -->

```dot
digraph G {
  rankdir=LR; bgcolor="transparent"; nodesep=0.7; ranksep=0.42; newrank=true;
  node [shape=box, style="rounded,filled", fontname="Noto Sans TC", fontsize=14, fillcolor="#f3f4f6", color="#9ca3af", margin="0.32,0.1"];
  edge [fontname="Noto Sans TC", fontsize=12, color="#6b7280"];
  S [label="SOAR /\n郵件閘道"];
  U [label="urlscan.io\n公開紀錄", fillcolor="#fef3c7", color="#d97706"];
  subgraph cluster_g { label=<<table border="0" cellpadding="0" cellspacing="0"><tr><td width="290" height="22" fixedsize="true">模組一：送審閘道（防自己外洩）</td></tr></table>>; labeljust=l; margin=14; fontname="Noto Sans TC"; fontsize=14; fontcolor="#1d4ed8"; style="rounded"; color="#2563eb";
    R [label="① 規則層\n參數名、JWT、熵值", fillcolor="#dbeafe"];
    L [label="② LLM 層\n只看「不確定」", fillcolor="#dbeafe"];
    P [label="③ 政策\n照送／遮罩／不送", fillcolor="#dbeafe"];
  }
  subgraph cluster_m { label=<<table border="0" cellpadding="0" cellspacing="0"><tr><td width="290" height="22" fixedsize="true">模組二：外洩監控（防別人外洩）</td></tr></table>>; labeljust=r; margin=14; fontname="Noto Sans TC"; fontsize=14; fontcolor="#15803d"; style="rounded"; color="#16a34a";
    X [label="告警 →\n一鍵作廢 token", fillcolor="#dcfce7"];
    K [label="拿 token 查自家 DB\n（不點連結）", fillcolor="#dcfce7"];
    M [label="定期搜尋\ndomain:自家網域", fillcolor="#dcfce7"];
  }
  {rank=same; R; X;} {rank=same; L; K;} {rank=same; P; M;}
  S -> R; R -> L [label="　不確定　"]; L -> P; P -> U [label="　送審　", color="#2563eb", fontcolor="#1d4ed8"];
  K -> R [style=dashed, color="#16a34a", fontcolor="#15803d", constraint=false, label="　確認過的鑰匙 → 規則　"];
  X -> K [dir=back]; K -> M [dir=back]; M -> U [dir=back, label="　搜尋　", color="#d97706", fontcolor="#b45309"];
}
```

- **同一個客戶：企業資安團隊**，既收信（SOAR 送審員工的信），也發信（自家網域的連結）
- **模組一**：SOAR 只改一個網址；有鑰匙就**遮罩＋private**，沒鑰匙照常公開
- **模組二**：盯自家網域的公開紀錄，查自家 DB（**不點連結**）後一鍵作廢，並把確認過的鑰匙**教給模組一**

## 解法
### 防護工具自己不能變成外洩點

<!-- _layout: middle -->

- **API key** 只放環境變數，`.env` 不進 git
- 稽核紀錄**只存遮罩後網址**；token 作廢後立即刪除
- 儀表板防 XSS；管理 API 需金鑰
- LLM 出錯或拒答 → **fail closed**（當作有鑰匙）

## 差異
### 現有產品各管一段，沒有人處理「網址本身就是鑰匙」

<!-- _layout: middle -->

| 現有做法 | 它做什麼 | 為什麼擋不住 |
| :-- | :-- | :-- |
| urlscan 可見度設定[@urlscanblog] | 使用者自選公開或私人 | 靠人設對，設錯沒人發現 |
| Cloudflare URL Scanner[@cfscanner] | 疑似個資的掃描自動不公開 | 只管自家；網址已送出才處理 |
| DLP（如 Microsoft Purview） | 擋卡號、身分證等外流 | 隨機 token 看起來不像個資 |
| 金鑰掃描（GitGuardian 等） | 找程式碼裡的 API key | 認固定前綴，重設 token 沒有 |
| 外洩憑證監控（如 SpyCloud） | 監控外洩的帳號密碼 | 不看掃描服務，也不能作廢 |

<style scoped>table { font-size: 13pt; }</style>

## 差異
### 不是串接兩個工具：三個現有產品沒有的核心技術

<!-- _layout: "a b c" "d d d" / 1fr 1fr 1fr middle -->

::: a
> [!NOTE] ① 認得「沒有格式的鑰匙」
> 重設 token 是隨機字串，沒有前綴可比對；我們用參數語意、路徑、熵值判斷，不確定才問 LLM
>
> ➔ 實測誤攔率僅 0.3%
:::

::: b
> [!TIP] ② 遮罩，而不是封鎖
> 只拿掉鑰匙並改 private；其他網址照常公開，社群情資不受影響
>
> ➔ DLP 只能擋或放
:::

::: c
> [!IMPORTANT] ③ 發信方的閉環
> 發現外洩 → 查自家 DB 驗證（不點連結，點了可能用掉 token）→ 一鍵作廢
>
> ➔ 監控產品只會通知
:::

::: d
- **兩個模組互相學習**：模組二向網站確認過的鑰匙，自動變成模組一的規則，連偵測器漏掉的短代碼（如訂位代號）也學得到
- urlscan 和 SOAR 是**被保護的對象**，不是我們的元件
:::

<style scoped>.area-a, .area-b, .area-c { align-self: stretch; } .admonition { height: 100%; box-sizing: border-box; padding: 10px 14px; } .admonition p { line-height: 1.5; }</style>

## 市場
### 切入 SOAR × 郵件安全，3 年目標 370 家客戶

<!-- _layout: middle -->

| | 規模 | 推估方式 |
| :-- | --: | :-- |
| **TAM** | 71 億美元 | SOAR 18.7 億[@mordorsoar]＋郵件安全 52.3 億[@mordoremail]（2025） |
| **SAM** | 1.1–3.7 億美元／年 | 約 1.9–6.2 萬個 SOAR 用戶 × 年費 6,000 美元（假設） |
| **SOM** | 220 萬美元／年 | 3 年取得 1%，約 370 家 |

- **一個買家買兩個模組**：有 SOAR 的企業資安團隊，同時防自己外洩、防別人外洩
- 兩個市場年成長 **12–19%**；先從 urlscan 的 650+ 付費客戶與 SOAR 套件市集切入

## 可行性
### 620 筆測試網址：召回率 99.7%，加上 LLM 後誤攔率 6.5% → 0.3%

<!-- _layout: middle -->

| 設定 | 召回率 | 誤攔率 | 困難案例誤攔 |
| :-- | --: | --: | --: |
| 只用規則（不確定就攔） | 99.7% | 6.5% | 40% |
| **規則＋Gemini** | **99.7%** | **0.3%** | **0%** |

- **96% 網址規則直接判斷**（< 0.1 ms）；只有 4% 不確定的才問 LLM（中位數 1.5 秒）
- **寧可誤攔、不可漏攔**：LLM 出錯或額度用完時一律攔下
- 技術：Python＋FastAPI、規則＋熵值、Gemini／Claude API、urlscan 搜尋 API

## Demo
### 情境一 沒有防護：SOAR 公開送審，攻擊者一搜就接管帳號

<!-- _layout: "a a" "b c" / 3fr 2fr middle -->

::: a
**① SOAR 把 alice 的重設連結「公開」送審 → 攻擊者搜尋商城網域就找到**

![](figures/scan-found.png)
:::

::: b
**② 用連結改密碼、登入**

![](figures/takeover.png)
:::

::: c
- 手機、地址、付款卡全看得到
- 全程只靠**公開搜尋**，沒有入侵
:::

<style scoped>.body.layout { --fig-max: 100cqw; } .area > p:first-child { margin-bottom: 4px; }</style>

## Demo
### 情境二 模組一：SOAR 只改一個網址，token 被遮罩並改成私人

<!-- _layout: middle -->

![](figures/soar-guard.png)

- 有鑰匙的連結：`token=REDACTED`＋**私人**；沒鑰匙的首頁照常**公開**，社群情資不受影響
- 攻擊者再搜尋：找不到 bob 的連結

## Demo
### 情境二 模組二：別家公司外洩，商城數秒內發現、一鍵作廢

<!-- _layout: "a a" "b c" / 1fr 1fr middle -->

::: a
![](figures/dash-alert.png)
:::

::: b
![](figures/link-dead.png)
:::

::: c
- carol 的公司沒裝閘道，連結照樣公開
- 監控拿 token 查商城 DB（**不點連結**）→ 一鍵作廢
- 攻擊者打開連結：**已作廢**
:::

<style scoped>.body.layout { --fig-max: 100cqw; }</style>

## PoC
### GitHub 公開、三行指令重現

<!-- _layout: middle -->

```bash {.no-lines}
git clone https://github.com/tsai0815/linkleakguard
./run_demo.sh            # 商城、信箱＋SOAR、mock urlscan、閘道＋儀表板
python eval/evaluate.py  # 重現評估結果
```

- 模組化（偵測、閘道、監控、儀表板），附 README、測試資料集與 pytest
- Demo 影片是實際操作的螢幕錄影，`python demo/record_video.py` 可重錄

## 總結
### 網址就是鑰匙

<!-- _layout: middle -->

> [!SUMMARY] LinkLeak Guard
> 鑰匙**送出前被攔下**，**外流後第一時間作廢**，同時不犧牲社群的威脅情資。

**下一步**：找 SOC 人員試用收集回饋、支援更多掃描服務（VirusTotal、Cloudflare）
