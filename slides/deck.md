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
  @misc{mordorsoar, title={Security Orchestration, Automation and Response Market}, author={{Mordor Intelligence}},
    year={2025}, url={https://www.mordorintelligence.com/industry-reports/security-orchestration-automation-and-response-market}}
  @misc{mordoremail, title={Email Security Market}, author={{Mordor Intelligence}}, year={2025},
    url={https://www.mordorintelligence.com/industry-reports/email-security-market}}
---

<style>
section { --body-size: 16pt !important; --table-size: 14pt !important; --code-size: 13pt !important; }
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

```dot {scale=0.95}
digraph G {
  rankdir=LR; bgcolor="transparent"; nodesep=0.5; ranksep=0.9;
  node [shape=box, style="rounded,filled", fontname="Noto Serif CJK TC", fontsize=13, fillcolor="#f3f4f6", color="#9ca3af", margin="0.18,0.1"];
  edge [fontname="Noto Serif CJK TC", fontsize=12, color="#6b7280"];
  A [label="攻擊者", fillcolor="#fee2e2", color="#dc2626"];
  W [label="網站\n(電商 / SaaS)"];
  C [label="受害者公司\n郵件閘道 + SOAR"];
  U [label="urlscan.io\n公開紀錄", fillcolor="#fef3c7", color="#d97706"];
  A -> W [label="① 對受害者 email\n按「忘記密碼」"];
  W -> C [label="② 寄出重設信"];
  C -> U [label="③ 自動以 Public 送審", color="#d97706", fontcolor="#b45309"];
  U -> A [label="④ 搜尋 domain:網站\n拿到連結、改密碼", color="#dc2626", fontcolor="#b91c1c", constraint=false];
}
```

- 研究只**量測**問題；現有對策只有「請使用者把可見度設對」，**沒有可部署的防護工具**

## 解法
### LinkLeak Guard：送出前攔下鑰匙，外流後立刻作廢

<!-- _layout: middle -->

```dot
digraph G {
  rankdir=LR; bgcolor="transparent"; nodesep=0.25; ranksep=0.42; newrank=true;
  node [shape=box, style="rounded,filled", fontname="Noto Serif CJK TC", fontsize=14, fillcolor="#f3f4f6", color="#9ca3af", margin="0.22,0.07"];
  edge [fontname="Noto Serif CJK TC", fontsize=12, color="#6b7280"];
  S [label="SOAR /\n郵件閘道"];
  U [label="urlscan.io\n公開紀錄", fillcolor="#fef3c7", color="#d97706"];
  subgraph cluster_g { label="模組一：送審閘道（SOC 端）"; labeljust=l; fontname="Noto Serif CJK TC"; fontsize=14; fontcolor="#1d4ed8"; style="rounded"; color="#2563eb";
    R [label="① 規則層\n參數名、JWT、熵值", fillcolor="#dbeafe"];
    L [label="② LLM 層\n只看「不確定」", fillcolor="#dbeafe"];
    P [label="③ 政策\n照送 / 遮罩+private / 不送", fillcolor="#dbeafe"];
  }
  subgraph cluster_m { label="模組二：外洩監控（網站端）"; labeljust=r; fontname="Noto Serif CJK TC"; fontsize=14; fontcolor="#15803d"; style="rounded"; color="#16a34a";
    X [label="告警 →\n一鍵作廢 token", fillcolor="#dcfce7"];
    K [label="拿 token 查自家 DB\n（不點連結）", fillcolor="#dcfce7"];
    M [label="定期搜尋\ndomain:自家網域", fillcolor="#dcfce7"];
  }
  {rank=same; R; X;} {rank=same; L; K;} {rank=same; P; M;}
  S -> R; R -> L [label="不確定"]; L -> P; P -> U [label="送審", color="#2563eb", fontcolor="#1d4ed8"];
  X -> K [dir=back]; K -> M [dir=back]; M -> U [dir=back, label="搜尋", color="#d97706", fontcolor="#b45309"];
}
```

- **模組一（SOC）**：相容 urlscan API，SOAR 只改一個網址；有鑰匙就**遮罩＋強制 private**，沒鑰匙照常公開
- **模組二（網站方）**：監控公開紀錄，拿 token 查自家 DB（**不點連結**），一鍵作廢

## 解法
### 防護工具自己不能變成外洩點

<!-- _layout: middle -->

- **API key** 只放環境變數，`.env` 不進 git
- 稽核紀錄**只存遮罩後網址**；token 作廢後立即刪除
- 儀表板防 XSS；管理 API 需金鑰
- LLM 出錯或拒答 → **fail closed**（當作有鑰匙）

## 市場
### 切入 SOAR × 郵件安全，3 年目標 370 家客戶

<!-- _layout: middle -->

| | 規模 | 推估方式 |
| :-- | --: | :-- |
| **TAM** | 71 億美元 | SOAR 18.7 億[@mordorsoar]＋郵件安全 52.3 億[@mordoremail]（2025） |
| **SAM** | 1.1–3.7 億美元／年 | 約 1.9–6.2 萬個 SOAR 用戶 × 年費 6,000 美元（假設） |
| **SOM** | 220 萬美元／年 | 3 年取得 1%，約 370 家 |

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
### 沒有防護：重設連結出現在公開紀錄，任何人都能改密碼

![](figures/leak-search.png)

![](figures/reset-ok.png)

## Demo
### 有防護：token 被遮罩；外洩連結 0.4 秒內告警，一鍵作廢

![](figures/dash-alert.png)

![](figures/reset-dead.png)

## PoC
### GitHub 公開、一行指令重現

<!-- _layout: middle -->

```bash {.no-lines}
git clone https://github.com/tsai0815/linkleakguard
./run_demo.sh            # 測試商店、mock urlscan、閘道＋儀表板
python eval/evaluate.py  # 重現評估結果
```

- 模組化（偵測、閘道、監控、儀表板），附 README、測試資料集與 pytest

## 總結
### 網址就是鑰匙

<!-- _layout: middle -->

> [!SUMMARY] LinkLeak Guard
> 鑰匙**送出前被攔下**，**外流後第一時間作廢**，同時不犧牲社群的威脅情資。

**下一步**：實測 LLM 層、找 SOC 人員試用收集回饋、支援更多掃描服務
