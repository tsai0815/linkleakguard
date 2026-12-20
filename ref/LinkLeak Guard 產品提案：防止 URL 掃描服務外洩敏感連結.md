# LinkLeak Guard 產品提案：防止 URL 掃描服務外洩敏感連結

2026年12月16日 · @Tsai3

## 摘要

LinkLeak Guard 是一道放在企業資安自動化流程（SOAR、郵件安全閘道）與公開 URL 掃描服務之間的閘道：網址送去掃描前，先判斷裡面有沒有「鑰匙」（重設密碼 token、文件分享連結、JWT），有就強制改成私人掃描或遮掉 token；另外持續監控公開掃描紀錄，一旦自家網站發出的敏感連結被公開，立即告警並作廢。

- **問題**：IEEE S&P 2026 的 LeakyLinks 研究在公開掃描紀錄中找到 4,000 多個能直接存取個資的連結（精確度 97%），而且有可疑的第三方在固定撿拾這些連結。
- **差異**：現有做法只有「請使用者把可見度設定正確」；LinkLeak Guard 改成自動判斷、強制執行，並在外洩時第一時間發現。
- **PoC**：FastAPI 代理＋規則與 LLM 分類＋urlscan 搜尋 API 監控，可在一週內做出完整 Demo。

## 問題背景

資安工具為了檢查可疑網址，會自動把網址送去公開的掃描服務，結果把網址裡的存取權限一起公開了。

### 有些網址本身就是鑰匙

重設密碼、免密碼登入、文件分享、訂位查詢、會議邀請等連結，網址裡都帶著一串 token，網站看到 token 就放行，不再確認身分。例如：

```
https://shop.example/reset-password?token=8f3a9c2e71b4...
https://docs.google.com/document/d/1AbC.../edit?usp=sharing
```

這類網址（capability URL）的安全性，完全建立在「只有收件人知道它」這個前提上。

### URL 掃描服務與公開可見度

urlscan.io 是一個免費的網址檢查服務：你給它一個網址，它用雲端的隔離瀏覽器替你打開，回報網頁截圖、連到哪些伺服器、轉址經過哪裡，以及是否疑似釣魚。資安人員收到可疑連結時用它檢查，不必冒險在自己電腦上點開。VirusTotal、Cloudflare Radar 等也提供類似服務。每次送審（把網址送去掃描）都要選擇可見度：

| 可見度 | 誰看得到網址與掃描結果 |
| --- | --- |
| Public（公開） | 任何人，會出現在首頁與公開搜尋 |
| Unlisted（不列出） | 送審者本人，以及付費的 urlscan Pro 用戶 |
| Private（私人） | 只有送審者 |

**為什麼會有人公開送審**

- **公開對資安社群有價值**：釣魚網站壽命很短，公開的掃描結果讓其他研究人員與防護廠商更快發現同一批釣魚網站，付費客戶也會收到這些資料作為威脅情資。
- **公開是預設值**：API 送審若沒有指定可見度，就套用帳號設定；API 文件列出的預設值是 public。
- **免費額度差 100 倍**：免費方案的公開掃描額度是 5,000 次，私人掃描只有 50 次（[urlscan 定價頁](https://urlscan.io/pricing/)）。需要大量自動掃描又不想付費的團隊，自然會選公開。
- **自動化不分好壞**：SOAR 把信中每個網址都送審，包括正常的重設密碼連結；設定流程的人通常沒想到網址本身就是鑰匙。

### 外洩怎麼發生

企業用郵件安全閘道與 SOAR（資安自動化平台）處理大量信件，流程常寫成「抽出信中所有網址 → 送去掃描」。只要其中一個整合把可見度設成 Public，員工收到的正常重設密碼信、合約簽署信也會被公開掃描。2022 年 Positive Security 的調查發現，有資安工具把收到的每個連結都以公開模式送進 urlscan.io，一份外洩的 DocuSign 合約就追溯到設定錯誤的 SOAR 工具（[The Hacker News](https://thehackernews.com/2022/11/experts-find-urlscan-security-scanner.html)）。

### 攻擊情境：帳號接管

1. 攻擊者在某網站對受害者的 email 按「忘記密碼」。
2. 重設信寄到受害者公司，公司的資安工具自動把連結公開送去 urlscan.io。
3. 攻擊者在 urlscan.io 搜尋該網站網域，找到重設連結。
4. 攻擊者設定新密碼，接管帳號。

### 研究數據：問題在 2026 年仍然存在

CISPA 等團隊的 LeakyLinks（IEEE S&P 2026）從 6 個主要掃描服務的公開 feed 收集超過 200 萬個網址，用 LLM 判斷是否能存取敏感個資，找到 4,000 多個外洩案例，精確度 97%，內容包括簽證文件、政府文件與訂位資料。研究架設的誘餌網頁證實，網址送審後確實有第三方前來造訪（[CISPA](https://cispa.de/en/leaky-links)）。研究也指出，風險多半來自多個系統之間的交互作用，而不是單一人員疏失。

## 要解決的問題與目標使用者

LinkLeak Guard 解決兩個問題：送審時把鑰匙一起公開，以及鑰匙外流後沒人發現。

| 目標使用者 | 痛點 | LinkLeak Guard 提供 |
| --- | --- | --- |
| 企業 SOC、資安維運團隊 | 自動化流程把員工信中的敏感連結公開送審，設錯一套整合就外洩 | 送審前自動判斷並強制處理含 token 的網址 |
| 發出敏感連結的網站（電商、SaaS、金融） | 自己發的重設密碼、文件連結被別家公司的工具公開，完全不知情 | 持續監控公開掃描紀錄，外洩即告警並建議作廢 token |
| MSSP（資安代管服務商） | 替多家客戶跑同一套自動化，任何設定錯誤影響所有客戶 | 統一的送審政策與稽核紀錄 |

產品不取代 URL 掃描服務，也不關閉公開分享：沒有鑰匙的網址照常公開，社群威脅情資的價值得以保留。

## 解決方案與系統架構

LinkLeak Guard 由兩個模組組成：送審前的守門閘道，以及送審後的外洩監控。

*Diagram: 含 token 的網址在送出前被攔下，外洩時立即告警 (LinkLeak Guard 架構 · 送審閘道與外洩監控)*

### 模組一：送審閘道

閘道提供與 urlscan 相同的送審 API，現有 SOAR 只需把送審目標改指向它。每個網址經過兩層判斷：

1. **規則層**（快速、可重現）：可疑參數名稱（token、key、sig、code、auth、reset、pwd、session）、JWT 格式（eyJ 開頭、以兩個點分三段）、高熵亂碼字串、已知敏感路徑（/reset-password、Google Docs 的 usp=sharing、Dropbox 的 /s/、Zoom 的 pwd=）。
2. **LLM 層**：只處理規則判斷不了的網址，依 LeakyLinks 的做法判斷是否可能存取個資。

判斷後依政策處理：無鑰匙照原設定送出；有鑰匙則強制改為 private、遮罩 token 後送出，或對自家及白名單網域直接不送。所有決定都留下稽核紀錄。

### 模組二：外洩監控

送審閘道只管得到自己公司送出的網址。外洩監控處理另一種情況：**你的網站發給客戶的連結，被別家公司的資安工具公開掃描了**。對方的設定你控制不了，只能事後盡快發現並讓鑰匙失效。

**為什麼需要**

- 電商、SaaS、銀行每天寄出大量重設密碼、訂單查詢、文件分享連結，收件人分散在成千上萬家公司。
- 只要任何一位收件人的郵件閘道或 SOAR 以公開模式送審，連結就會出現在公開紀錄裡，網站方不會收到任何通知。
- 攻擊者也在盯同一批公開紀錄：LeakyLinks 的誘餌網頁證實，網址送審後確實有第三方前來造訪。發現得越晚，鑰匙被搶先使用的機會越大。

**運作方式**

1. **定期查詢**：例如每 15 分鐘，用 urlscan 搜尋 API 以自家網域為條件，取回最近的公開掃描紀錄。
2. **去除重複**：只處理上次查詢之後新出現的紀錄。
3. **判斷是否含鑰匙**：沿用模組一的規則與 LLM 分類。
4. **比對自家系統**：網站方直接拿 token 查自己的資料庫，確認這把鑰匙是否仍有效、屬於哪個帳號。過程中不需要、也不應該點開那個連結。
5. **處置**：作廢 token（使用者需重新申請）、通知帳號擁有者、檢查該帳號有無異常登入、向掃描服務申請刪除紀錄，並記下外洩來源。

**示意時間線**

10:00 客戶 A 申請重設密碼 → 10:01 客戶 A 公司的郵件閘道把連結公開送審 → 10:15 LinkLeak Guard 查到紀錄，確認 token 仍有效 → 立即作廢並通知客戶 A。攻擊者若在 10:20 才找到這條連結，它已經失效。

**限制**

- 只看得到提供公開搜尋的服務（主要是 urlscan.io），其他服務的資料可能需要付費帳號才能查。
- 查詢有頻率限制，無法做到即時偵測；網站縮短 token 有效期限可以降低風險，兩者應搭配使用。
- 這個模組的使用者必須是發出連結的網站本身，因為只有網站方能作廢 token。

## 與現有產品比較

現有對策都是「請使用者設定正確」，LinkLeak Guard 是唯一自動判斷網址內容並強制執行、且在外洩後主動偵測的方案。

| 方案 | 做什麼 | 會判斷網址含不含鑰匙 | 設定錯誤時仍有保護 | 外洩後偵測 |
| --- | --- | --- | --- | --- |
| urlscan.io 可見度設定、上限、刪除規則 | 使用者自行設定掃描可見度；可清除符合條件的舊掃描、封鎖特定網域 | 否 | 否 | 否（需人工發現後刪除） |
| SOAR 平台的 urlscan 整合（Google SecOps、Splunk SOAR 等） | 提供 visibility 參數，自動送審 | 否 | 否 | 否 |
| LeakyLinks、The Silent Spill 等學術研究 | 量測外洩規模、提出建議 | 研究用分類器 | 不適用（非可部署工具） | 一次性量測 |
| **LinkLeak Guard** | 送審閘道＋外洩監控 | 是（規則＋LLM） | 是（閘道強制執行政策） | 是（持續監控） |

比較依據為公開文件與 2026 年 12 月的競品搜尋，未找到直接競品；提案前建議再以「urlscan proxy」「URL redaction SOAR」等關鍵字確認一次。

## PoC 實作流程

PoC 在 12/17–12/24 內完成，以自架的測試網站產生假 token，不使用或點擊任何他人外洩的真實連結。

**技術選型**

- 後端：Python＋FastAPI，實作與 urlscan 送審 API 相同介面的代理。
- 偵測：正規表示式與熵值計算；LLM 只處理規則不確定的網址。
- 監控：排程工作呼叫 urlscan 搜尋 API。
- 前端：儀表板，列出攔截紀錄、處理方式與外洩告警。
- 測試網站：會發出假重設密碼連結的小網站，且支援 token 作廢。

**時程**

1. 12/17：建測試資料集（正常網址與各類含 token 網址，各數百筆）與測試網站。
2. 12/18：規則層偵測器，在測試集上量測準確率與誤攔率。
3. 12/19：LLM 層與處理政策（照送、改 private、遮罩、不送），串成 FastAPI 代理。
4. 12/20：外洩監控模組與告警，串接測試網站的 token 作廢。
5. 12/21：儀表板；若在第 16 週報告，當天以此版本 Demo。
6. 12/22–12/23：錄 Demo 影片、撰寫 GitHub README（安裝、執行、架構）、清除程式中的 API key。
7. 12/24：繳交簡報、Demo 影片與 GitHub。

評分標準會對明顯資安漏洞扣分，因此 urlscan 與 LLM 的 API key 一律放環境變數，不進 GitHub。

## Demo 情境與評估指標

Demo 以「同一封重設密碼信，有無 LinkLeak Guard」的對比呈現，約 2 分鐘。

1. 測試網站寄出假重設密碼信，進入模擬的 SOAR 流程。
2. **沒有 LinkLeak Guard**：連結以 Public 送出，在 urlscan.io 搜尋得到，點進去可以直接改密碼。
3. **有 LinkLeak Guard**：儀表板顯示「偵測到 token，已強制 private 並遮罩」，公開搜尋找不到。
4. **外洩監控**：模擬別家公司公開掃描了測試網站的連結，儀表板跳出告警，一鍵作廢 token 後連結失效。

Demo 中以 Public 送出的只有假 token，完成後向 urlscan 申請刪除。

**評估指標**（在自建測試集上量測，作為「技術可行性」證據）

| 指標 | 定義 | 為什麼重要 |
| --- | --- | --- |
| 召回率 | 含鑰匙的網址中，被正確攔下的比例 | 漏攔一個就可能外洩 |
| 誤攔率 | 正常網址中，被錯誤改為 private 的比例 | 太高會損害社群威脅情資的價值 |
| 規則層覆蓋率 | 不需呼叫 LLM 就能決定的比例 | 影響速度與成本 |
| 閘道延遲 | 每個網址多花的處理時間（毫秒） | SOAR 自動化不能被拖慢 |
| 外洩偵測時間 | 公開紀錄出現到告警的時間 | 攻擊者也在盯著公開 feed |

## 市場規模、風險與限制

LinkLeak Guard 切入的是 SOAR 與郵件安全兩個市場的交集，兩者 2025 年合計約 71 億美元。

| 市場 | 2025 年規模（億美元） | 預測（億美元） | 年複合成長率 | 來源 |
| --- | --- | --- | --- | --- |
| SOAR（資安自動化協作） | 18.7 | 44.2（2030） | 18.82%（2025–2030） | [Mordor Intelligence](https://www.mordorintelligence.com/industry-reports/security-orchestration-automation-and-response-market) |
| 郵件安全 | 52.3 | 106.4（2031） | 12.57%（2026–2031） | [Mordor Intelligence](https://www.mordorintelligence.com/industry-reports/email-security-market) |

市調公司的數字彼此差異不小，簡報中建議標明來源，並以「使用自動化 URL 送審的 SOC」與「發出 capability URL 的網站」作為可服務市場的推估起點。

**風險與限制**

- **誤攔**：正常網址被改為 private 會減少共享情資；以誤攔率量測並調整規則。
- **遮罩 token 後掃描結果變少**：去掉 token 可能只看到登入頁；對已知正常的網域改為不送。
- **掃描本身可能耗掉一次性 token**：掃描器點開重設連結，可能讓收件人的連結失效，這也是「不送」選項的理由。
- **掃描服務端改善**：若掃描服務日後預設隱藏敏感連結，閘道價值下降；外洩監控仍可涵蓋其他服務。
- **倫理**：測試只用自建網站的假 token；監控公開 feed 時不點擊、不使用他人的連結。

## 參考資料

- [LeakyLinks 研究介紹（CISPA）](https://cispa.de/en/leaky-links)
- [LeakyLinks 論文 PDF（IEEE S&P 2026）](https://swag.cispa.saarland/papers/mustafa2026leakylinks.pdf)
- [The Silent Spill: Measuring Sensitive Data Leaks Across Public URL Repositories（arXiv 2602.21826）](https://arxiv.org/pdf/2602.21826)
- [Experts Find urlscan Security Scanner Inadvertently Leaking Sensitive URLs（The Hacker News, 2022）](https://thehackernews.com/2022/11/experts-find-urlscan-security-scanner.html)
- [urlscan.io 整合文件（Google SecOps）](https://docs.cloud.google.com/chronicle/docs/soar/marketplace-integrations/urlscan-io)
- [SOAR 市場規模（Mordor Intelligence）](https://www.mordorintelligence.com/industry-reports/security-orchestration-automation-and-response-market)
- [郵件安全市場規模（Mordor Intelligence）](https://www.mordorintelligence.com/industry-reports/email-security-market)
