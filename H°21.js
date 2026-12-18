// H°21 — Concord 内核订阅覆写脚本（重写版）
// 原创实现。分组：主代理/静态/国内流量 + 谷歌/AI/YouTube/Netflix/TikTok/Spotify/
// E-Hentai/Telegram/Meta/X/Discord/GitHub/Microsoft/Apple/Steam/PayPal/兜底，
// 低倍率/高倍率/家宽有节点才显示。各服务组默认适合地区（订阅里有才用），
// 地区组第一项自动池（url-test），也可手动钉节点；
// 手动选择永远最外层，不被自动选优覆盖。国内流量默认直连，可切国内节点（免流）。
// 垃圾节点屏蔽、247 地区识别、银行真 IP 直连、TG 裸 IP 前置、谷歌统一出口。
// 用法：在支持 JS 覆写的客户端填入本脚本链接，刷新订阅即可。

const FINANCE_DOMAINS = [
  "icbc.com.cn", "ccb.com", "abchina.com", "bankcomm.com", "boc.cn",
  "psbc.com", "cmbchina.com", "spdb.com.cn", "cib.com.cn", "cebbank.com",
  "cmbc.com.cn", "citicbank.com", "pingan.com", "hxb.com.cn", "cgbchina.com.cn",
  "bankofbeijing.com.cn", "bankofshanghai.com", "jsbchina.cn", "nbcb.com.cn",
  "hzbank.com.cn", "njcb.com.cn", "unionpay.com", "95516.com",
  "alipay.com", "tenpay.com", "mybank.cn", "webank.com"
];
