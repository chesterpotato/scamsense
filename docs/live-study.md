# 真實詐騙網站實測（虛擬機）

目的：量「網址＋真實頁面內容」對最近列管詐騙網站的偵測率。樣本是 2026-11 列管、模型沒看過的網域，隨機抽 500 個。

**只有第 4 步會連到詐騙網站，而且只能在虛擬機（VM）裡做。** 腳本不點擊、不輸入、不下載，開跑前會檢查隔離；檢查沒過就不會連線。虛擬機能大幅降低風險，但不是零風險，做完請刪除 VM。

## 0. 自我測試（Mac）

需要 Node.js（`brew install node`）。以下指令都在專案根目錄執行，這一步只連本機示範頁：

```bash
npm ci
npm run eval:live-selftest
```

## 1. 抽樣並打包（Mac）

```bash
node evaluation/live-study.mjs sample
node evaluation/live-study.mjs pack
```

樣本抽好後就固定，不要看了結果再重抽。

## 2. 建立 VM（Mac，Parallels Desktop）

1. 從 [Debian 官網](https://www.debian.org/CD/netinst/) 下載 Debian 13 的 **arm64** netinst ISO。
2. Parallels →「檔案」→「新增」→「從映像檔安裝」，選剛下載的 ISO。名稱用 `scamsense-live`，並勾選「安裝前自訂設定」。
3. 在自訂設定裡：
   - 硬體：記憶體 8 GB、硬碟 30 GB，網路選「共享網路」。
   - 安全性：開啟「將 Linux 與 Mac 隔離」。
   - 選項 → 共享：Mac 資料夾選「無」。
4. 安裝 Debian：使用者名稱用 `tester`，密碼用新的、沒在別處用過的；root 密碼**留空**（這樣 `tester` 才能用 sudo）。軟體選擇只勾 **SSH server** 和 **standard system utilities**。
5. **不要安裝 Parallels Tools**，它的用途就是讓 VM 和 Mac 互通。
6. 在 VM 視窗登入，執行 `ip -4 addr`，記下 `10.211.55.` 開頭的 IP。

選單名稱可能因版本或語言略有不同。

## 3. 設定 VM（這時還沒連詐騙網站）

在 Mac 傳檔並登入，把 `<VM的IP>` 換成剛才記下的 IP：

```bash
scp evaluation/live-study/scamsense-live.tar.gz tester@<VM的IP>:
ssh tester@<VM的IP>
```

以下在 VM 裡執行：

```bash
mkdir scamsense && tar -xzf scamsense-live.tar.gz -C scamsense && cd scamsense
sudo bash evaluation/live/setup-vm.sh
node evaluation/live-study.mjs selftest
node evaluation/live-study.mjs check
```

`setup-vm.sh` 會安裝 Chromium 和 Node.js、把 DNS 改成 1.1.1.1（台灣的 DNS 會停止解析 165 列管網域），並設防火牆，禁止 VM 連到你的 Mac、路由器和其他內網裝置。

看到「自我測試通過」和「隔離檢查通過」後，在 Parallels 建立一個快照。

## 4. 連線實測（VM 裡）

先讓 Mac 改用**手機熱點**，不要用學校或家裡的網路。詐騙網站會看到這個網路的 IP。

先試 10 個：

```bash
cd scamsense
node evaluation/live-study.mjs visit --isolated-vm --limit 10
```

正常的話再跑完全部：

```bash
node evaluation/live-study.mjs visit --isolated-vm
```

中斷後重跑同一個指令會接續。過程中不要在 VM 裡登入任何帳號，也不要手動打開這些網站。

## 5. 取回結果並刪除 VM

在 Mac 執行，只取回文字紀錄和截圖：

```bash
scp tester@<VM的IP>:scamsense/evaluation/live-study/records.jsonl evaluation/live-study/
scp -r tester@<VM的IP>:scamsense/evaluation/live-study/shots evaluation/live-study/
```

確認檔案都在之後，把 VM 連同快照刪除（移到垃圾桶並清空）。`records.jsonl` 含詐騙頁文字與網址，不要點開裡面的網址。整個 `evaluation/live-study/` 已被 `.gitignore` 排除。

## 6. 人工標記（Mac）

```bash
node evaluation/live-study.mjs label
```

打開 <http://127.0.0.1:8799/>，只會看到截圖，不會連到網站，也看不到系統分數（避免影響判斷）。按 1–4 標記：

| 鍵 | 標記 | 標準 |
| --- | --- | --- |
| 1 | 仍有詐騙或高度可疑的內容 | 假購物、假投資、假客服、索取個資等頁面仍在；看起來正常的商店也算，因為網域都在 165 名單上 |
| 2 | 已失效 | 空白、錯誤、停放、待售、165 攔截頁、只有驗證機器人畫面 |
| 3 | 看起來是正常網站 | 內容和詐騙無關 |
| 4 | 無法判斷 | 只有登入框、沒有截圖等 |

### 多人分工（選用）

```bash
node evaluation/live-study.mjs share --people 3
```

每人一個離線 HTML 檔（不需要網路或帳號），前 30 張相同，用來計算一致率，其餘平均分配。標完按「下載標記檔」，把 `labels-N-of-3.json` 收進 `evaluation/live-study/team/`，再合併：

```bash
node evaluation/live-study.mjs merge
```

- 答案不同的截圖不會自動決定，請討論後用上面的 `label` 補標。
- 有人誤解規則時，用 `share --people 3 --redo N` 產生第 N 位的重標檔；第一輪檔案放進 `live-study/round1/`，報告會同時列出兩輪一致率。
- 截圖可能含成人內容與詐騙頁面，只私下傳給組員，不要放上 GitHub 或公開網站。

## 7. 產生結果

```bash
node evaluation/live-study.mjs report
```

結果在 `evaluation/results/live-study-summary.md`。報告會列出連不上和已失效的數量；標記沒做完時會註明「不可引用」。看到結果後不要再調規則並重算同一批樣本，否則就不是獨立測試。

## 附註：沒有 Parallels 時改用 UTM

免費的 UTM（`brew install --cask utm`）也可以：選 Virtualize → Linux，**不要勾** Apple Virtualization；網路模式選 Emulated VLAN，Port Forward 新增 TCP，Guest Port `22`、Host Port `2222`；關閉所有共享。之後 `ssh` 加上 `-p 2222`、`scp` 加上 `-P 2222`，IP 用 `127.0.0.1`。不要開 UTM 的「Isolate Guest from Host」，它可能會連外網一起斷掉；隔離由 `setup-vm.sh` 的防火牆負責。
