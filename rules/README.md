# H°21 自有规则库

脚本 `H°21.js`（Concord 版）与 `H°21-mihomo.js`（mihomo 版）的显式域名规则，
从脚本里抽出来单独维护。公共库（MetaCubeX/meta-rules-dat）29 个规则集保留兜底，
本目录只管「哪个服务的域名走哪个组」这一层。

## 格式

每个 `.list` 文件是 mihomo / Concord 通用的 rule-provider 文本格式
（`behavior: domain`，`format: text`），一行一个域名：

```
+.example.com
```

`+.` 表示该域名及其所有子域名。不要加 `payload:`、不要加策略组名，
走哪个组由脚本里的 `RULE-SET,own-xxx,组名` 决定。

## 文件清单

| 文件 | 管什么 | 落组 |
|---|---|---|
| chatgpt.list | ChatGPT / OpenAI | ChatGPT |
| claude.list | Claude / Anthropic | Claude |
| gemini.list | Gemini / AI Studio | Gemini |
| grok.list | Grok / xAI | Grok |
| copilot.list | Copilot | Copilot |
| perplexity.list | Perplexity | Perplexity |
| muse.list | Muse / Meta AI | Muse |
| ai.list | 未单列的 AI（HuggingFace、Cursor） | AI |
| youtube.list | YouTube | YouTube |
| google.list | 谷歌全家桶（含 google.cn 等国区域名） | 谷歌 |
| telegram.list | Telegram | Telegram |
| netflix.list | Netflix | Netflix |
| tiktok.list | TikTok | TikTok |
| spotify.list | Spotify | Spotify |
| emby.list | Emby 官网/Connect（机场 Emby 服务器域名不可预知，主要靠进程规则） | Emby |
| e-hentai.list | E-Hentai | E-Hentai |
| hentaipark.list | HentaiPark 内置源站+CDN 域名（132 条） | E-Hentai |
| meta.list | Facebook / Instagram / WhatsApp / Threads | Meta |
| x.list | X / Twitter | X |
| discord.list | Discord | Discord |
| github.list | GitHub | GitHub |
| microsoft.list | Microsoft / Office / Bing | Microsoft |
| apple.list | Apple / iCloud | Apple |
| steam.list | Steam | Steam |
| paypal.list | PayPal / Stripe / Wise | PayPal |
| finance.list | 国内银行 / 支付宝 / 微信支付 | 国内流量（同时用于 DNS 真 IP 解析） |
| ip-check.list | IP 检测站（64 条） | 主代理（仪表盘出口跟主代理一致） |

## 怎么改

1. 直接编辑对应 `.list` 文件，一行一个 `+.域名`，提交到 main 分支。
2. 客户端每 24 小时自动拉新（`interval: 86400`），不用改脚本、不用刷新订阅。
3. 想立刻生效：在客户端规则集页面手动更新对应 `own-xxx` 规则集；
   注意 jsdelivr 对 main 分支有缓存，刚提交的几分钟到几小时内可能拉到旧版。
4. 新增服务组需要改脚本（加组 + 加 `RULE-SET` 引用），只加域名改这里就够。

## 顺序说明

脚本里引用顺序：银行/IP 检测在前，其后 AI 子组 → YouTube → 谷歌 → 其余服务，
最后才是公共库的 site 规则集兜底。Gemini、YouTube 的子域名因此不会被
google.list 里的 `+.google.com`、`+.googleapis.com` 抢走。
