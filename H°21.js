/*
 * H°21 — Proxy Subscription Override (independent rewrite)
 * Target: mihomo / FlClash / Clash-compatible JS override (flat proxies input)
 *
 * Pipeline: normalize -> filter junk -> dedupe -> reserved-name rename
 * Groups: region auto-pool + select shell, main proxy, static, domestic,
 *         service groups, low/high-rate and residential pools, fallback.
 * Rules: private direct -> Telegram IP -> system direct -> finance direct ->
 *         ads reject -> CN direct -> service IP sets -> explicit domains ->
 *         service site sets -> process rules -> UDP reject -> MATCH fallback.
 *
 * Usage: paste this script link into a client that supports JS subscription
 * override, then refresh the subscription.
 */

"use strict";

const SCRIPT_NAME = "H°21";

// ---------------------------------------------------------------------------
// Region table: [label, match entries]. Short uppercase entries are treated as
// region codes with word boundaries; others are substring match (case-insensitive).
// ---------------------------------------------------------------------------
const REGIONS = [
  ["🇭🇰 香港", ["香港", "Hong Kong", "HongKong", "HKG", "HK"]],
  ["🇹🇼 台湾", ["台湾", "台灣", "Taiwan", "Taipei", "台北", "TPE", "TW"]],
  ["🇲🇴 澳门", ["澳门", "澳門", "Macau", "Macao", "MFM", "MO"]],
  ["🇯🇵 日本", ["日本", "Japan", "Tokyo", "东京", "東京", "Osaka", "大阪", "NRT", "HND", "KIX", "JP"]],
  ["🇰🇷 韩国", ["韩国", "韓國", "Korea", "Seoul", "首尔", "ICN", "KR"]],
  ["🇸🇬 新加坡", ["新加坡", "Singapore", "狮城", "SIN", "SG"]],
  ["🇺🇸 美国", ["美国", "美國", "United States", "USA", "America", "Los Angeles", "洛杉矶", "New York", "纽约", "Seattle", "西雅图", "San Jose", "California", "硅谷", "US"]],
  ["🇨🇦 加拿大", ["加拿大", "Canada", "Toronto", "多伦多", "Vancouver", "温哥华", "YYZ", "YVR", "CA"]],
  ["🇦🇺 澳大利亚", ["澳大利亚", "澳洲", "Australia", "Sydney", "悉尼", "Melbourne", "墨尔本", "AU"]],
  ["🇬🇧 英国", ["英国", "英國", "United Kingdom", "London", "伦敦", "UK", "GB"]],
  ["🇩🇪 德国", ["德国", "德國", "Germany", "Frankfurt", "法兰克福", "DE"]],
  ["🇫🇷 法国", ["法国", "法國", "France", "Paris", "巴黎", "FR"]],
  ["🇳🇱 荷兰", ["荷兰", "荷蘭", "Netherlands", "Amsterdam", "阿姆斯特丹", "NL"]],
  ["🇨🇳 中国大陆", ["中国大陆", "国内", "回国", "大陆", "China", "北京", "Shanghai", "上海", "广州", "深圳", "广东", "浙江", "江苏", "山东", "四川", "贵州", "Guizhou", "云南", "湖北", "湖南", "河南", "河北", "福建", "CN"]]
];

const OTHER_REGION = "🌍 其他地区";
const CN_REGION = "🇨🇳 中国大陆";

const REGION_PREF = ["🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡", "🇺🇸 美国", "🇰🇷 韩国", "🇬🇧 英国", "🇩🇪 德国"];

// ---------------------------------------------------------------------------
// Junk node name patterns: info lines, ads, expired markers, placeholders.
// ---------------------------------------------------------------------------
const JUNK_PATTERNS = [
  /剩余\s*(流量|时间|時間)?\s*[:：]?\s*[\d.]+\s*(gb|tb|mb|g|t)\b/i,
  /(剩余|剩餘)(流量|时间|時間)/,
  /(已用|总计|總计|总量)(流量)?\s*[:：]?\s*[\d.]+\s*(gb|tb|mb|g|t)?\b/i,
  /套餐(到期|剩余|流量|过期|過期)/,
  /(到期|过期|過期)(时间|日期|日)?\s*[:：]\s*\d/,
  /(已|已经)(到期|过期|失效|下线)/,
  /有效期(至|到|截止)/,
  /官网|官網|订阅链接|订阅地址|防失联|防失聯/,
  /https?:\/\//i,
  /\bwww\.[\w-]+\.[a-z]{2,}/i,
  /\bt\.me\//i,
  /(tg|telegram|qq|微信|官方|交流)\s*(群|频道|頻道)/i,
  /(广告|推广|招商|购买|续费|充值|客服)/i,
  /^(公告|通知|维护|維護)\s*[:：]?$/,
  /^\s*[-=_~*#+]{2,}.*[-=_~*#+]{2,}\s*$/,
  /^\s*\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2}日?\s*$/,
  /^\s*[\d.]+\s*(gb|tb|mb)\s*$/i
];

const JUNK_SERVERS = ["example.com", "example.org", "your-server", "your_server",
  "127.0.0.1", "0.0.0.0", "::1", "localhost"];

// ---------------------------------------------------------------------------
// Service registry: [name, test url, preferred regions, domains, site set, ip set]
// ---------------------------------------------------------------------------
const SERVICES = [
  ["Google", "https://www.google.com/", [ "🇭🇰 香港", "🇯🇵 日本", "🇹🇼 台湾", "🇸🇬 新加坡" ],
    ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "accounts.google.com",
     "play.google.com", "android.com", "1e100.net", "gvt1.com", "gvt2.com"],
    "google-site", "google-ip"],
  ["AI", "https://chatgpt.com/", [ "🇯🇵 日本", "🇸🇬 新加坡", "🇹🇼 台湾", "🇰🇷 韩国" ],
    ["openai.com", "chatgpt.com", "oaistatic.com", "anthropic.com", "claude.ai",
     "gemini.google.com", "x.ai", "grok.com", "perplexity.ai", "deepseek.com",
     "copilot.microsoft.com", "huggingface.co", "cursor.com", "moonshot.cn", "kimi.com", "meta.ai"],
    "ai-site", null],
  ["YouTube", "https://www.youtube.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com"],
    "youtube-site", null],
  ["Netflix", "https://www.netflix.com/", [ "🇹🇼 台湾", "🇭🇰 香港", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com"],
    "netflix-site", "netflix-ip"],
  ["TikTok", "https://www.tiktok.com/", [ "🇯🇵 日本", "🇰🇷 韩国", "🇹🇼 台湾", "🇸🇬 新加坡" ],
    ["tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly", "byteoversea.com"],
    "tiktok-site", null],
  ["Spotify", "https://open.spotify.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["spotify.com", "scdn.co", "spotifycdn.com"],
    "spotify-site", null],
  ["Telegram", "https://api.telegram.org/", [ "🇭🇰 香港", "🇸🇬 新加坡", "🇯🇵 日本", "🇹🇼 台湾" ],
    ["telegram.org", "t.me", "telegram.me", "cdn-telegram.org", "telegra.ph", "telesco.pe"],
    "telegram-site", "telegram-ip"],
  ["Meta", "https://www.facebook.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["facebook.com", "fbcdn.net", "fb.com", "messenger.com", "instagram.com", "cdninstagram.com",
     "threads.net", "whatsapp.com", "whatsapp.net"],
    "facebook-site", "facebook-ip"],
  ["X", "https://x.com/", [ "🇭🇰 香港", "🇯🇵 日本", "🇹🇼 台湾", "🇸🇬 新加坡" ],
    ["x.com", "twitter.com", "twimg.com", "t.co"],
    "twitter-site", "twitter-ip"],
  ["Discord", "https://discord.com/", [ "🇭🇰 香港", "🇯🇵 日本", "🇸🇬 新加坡", "🇹🇼 台湾" ],
    ["discord.com", "discord.gg", "discord.media", "discordapp.com", "discordcdn.com"],
    "discord-site", null],
  ["GitHub", "https://api.github.com/", [ "🇭🇰 香港", "🇯🇵 日本", "🇸🇬 新加坡", "🇹🇼 台湾" ],
    ["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
    "github-site", null],
  ["Microsoft", "https://www.microsoft.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com", "windows.net", "azure.com", "bing.com"],
    "microsoft-site", null],
  ["Apple", "https://www.apple.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["apple.com", "icloud.com", "mzstatic.com"],
    "apple-site", null],
  ["Steam", "https://store.steampowered.com/", [ "🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡" ],
    ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com"],
    "steam-site", null],
  ["PayPal", "https://www.paypal.com/", [ "🇺🇸 美国", "🇭🇰 香港", "🇸🇬 新加坡", "🇯🇵 日本" ],
    ["paypal.com", "stripe.com", "wise.com"],
    null, null]
];

const SERVICE_DOMAIN_MAP = new Map(SERVICES.map(s => [s[0], s[3]]));

// Domestic banking / payment domains -> 国内流量
const FINANCE_DOMAINS = [
  "icbc.com.cn", "ccb.com", "abchina.com", "bankcomm.com", "boc.cn", "psbc.com",
  "cmbchina.com", "spdb.com.cn", "cib.com.cn", "cebbank.com", "cmbc.com.cn",
  "citicbank.com", "pingan.com", "hxb.com.cn", "unionpay.com", "alipay.com",
  "tenpay.com", "mybank.cn", "webank.com"
];

// Process-name rules: [package, target group]
const PROCESS_RULES = [
  ["org.telegram.messenger", "Telegram"], ["org.telegram.messenger.web", "Telegram"],
  ["tw.nekomimi.nekogram", "Telegram"], ["com.exteragram.messenger", "Telegram"],
  ["com.twitter.android", "X"], ["com.discord", "Discord"],
  ["com.instagram.android", "Meta"], ["com.facebook.katana", "Meta"],
  ["com.whatsapp", "Meta"], ["com.valvesoftware.android.steam.community", "Steam"],
  ["com.github.android", "GitHub"], ["com.android.vending", "Google"],
  ["com.google.android.gms", "Google"], ["com.google.android.gm", "Google"],
  ["com.tencent.mm", "国内流量"], ["com.tencent.mobileqq", "国内流量"],
  ["com.eg.android.AlipayGphone", "国内流量"], ["com.taobao.taobao", "国内流量"],
  ["com.jingdong.app.mall", "国内流量"], ["com.xunmeng.pinduoduo", "国内流量"],
  ["com.ss.android.ugc.aweme", "国内流量"], ["tv.danmaku.bili", "国内流量"]
];

// Rule-set source paths
const RULE_BASE = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
const SITE_SET_PATHS = {
  "ai-site": "geosite/category-ai-!cn.mrs",
  "youtube-site": "geosite/youtube.mrs",
  "netflix-site": "geosite/netflix.mrs",
  "tiktok-site": "geosite/tiktok.mrs",
  "spotify-site": "geosite/spotify.mrs",
  "telegram-site": "geosite/telegram.mrs",
  "facebook-site": "geosite/facebook.mrs",
  "twitter-site": "geosite/twitter.mrs",
  "discord-site": "geosite/discord.mrs",
  "github-site": "geosite/github.mrs",
  "microsoft-site": "geosite/microsoft.mrs",
  "apple-site": "geosite/apple.mrs",
  "steam-site": "geosite/steam.mrs",
  "google-site": "geosite/google.mrs"
};
const IP_SET_PATHS = {
  "telegram-ip": "geoip/telegram.mrs",
  "facebook-ip": "geoip/facebook.mrs",
  "twitter-ip": "geoip/twitter.mrs",
  "netflix-ip": "geoip/netflix.mrs",
  "google-ip": "geoip/google.mrs"
};

const TEST_URL = "https://www.apple.com/library/test/success.html";

// ---------------------------------------------------------------------------
// Node helpers
// ---------------------------------------------------------------------------
const BOOL_FIELDS = new Set(["udp", "tls", "skip-cert-verify", "tfo", "mptcp", "fast-open", "reuse", "insecure"]);
const NUM_FIELDS = new Set(["port", "alterId", "routing-mark", "mtu", "up", "down", "recv-window", "send-window"]);

function normalizeNode(raw) {
  const node = JSON.parse(JSON.stringify(raw || {}));
  const walk = function (v) {
    if (Array.isArray(v)) { v.forEach(walk); return; }
    if (!v || typeof v !== "object") return;
    Object.keys(v).forEach(function (k) {
      const val = v[k];
      if (typeof val === "string" && BOOL_FIELDS.has(k)) {
        const t = val.trim().toLowerCase();
        if (t === "true") v[k] = true; else if (t === "false") v[k] = false;
      } else if (typeof val === "string" && NUM_FIELDS.has(k) && val.trim() !== "" && Number.isFinite(Number(val))) {
        v[k] = Number(val);
      } else {
        walk(val);
      }
    });
  };
  walk(node);
  node.name = String(node.name || "").replace(/[\u200b-\u200f\ufeff\u00ad]/g, "").replace(/\s+/g, " ").trim();
  node.type = String(node.type || "").trim().toLowerCase();
  node.server = String(node.server || "").trim();
  node.port = Number(node.port);
  ["tun", "external-ui", "external-ui-url", "mixed-port", "external-controller"].forEach(function (f) { delete node[f]; });
  return node;
}

const REQUIRED_FIELDS = {
  ss: ["cipher", "password"],
  ssr: ["cipher", "password", "protocol", "obfs"],
  vmess: ["uuid"],
  vless: ["uuid"],
  trojan: ["password"],
  hysteria2: ["password"],
  tuic: ["uuid", "password"],
  anytls: ["password"],
  wireguard: ["private-key"],
  ssh: ["username"]
};

function isValidNode(n) {
  if (!n.name || !n.type) return false;
  if (["direct", "reject", "dns", "pass", "compatible"].indexOf(n.type) >= 0) return false;
  if (!n.server || JUNK_SERVERS.indexOf(n.server.toLowerCase()) >= 0) return false;
  if (!Number.isInteger(n.port) || n.port < 1 || n.port > 65535) return false;
  if (!/[0-9A-Za-z一-鿿]/.test(n.name)) return false;
  if (JUNK_PATTERNS.some(function (re) { return re.test(n.name); })) return false;
  const req = REQUIRED_FIELDS[n.type];
  if (req) {
    const missing = req.some(function (f) { return n[f] === undefined || n[f] === null || String(n[f]).trim() === ""; });
    if (missing) return false;
  }
  return true;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.keys(value).sort().reduce(function (acc, k) {
      acc[k] = canonical(value[k]); return acc;
    }, {});
  }
  return value;
}

function codeRegex(code) {
  return new RegExp("(^|[^A-Za-z0-9])" + code + "($|[^A-Za-z0-9])", "i");
}

function regionOf(name) {
  const lower = name.toLowerCase();
  for (const entry of REGIONS) {
    const label = entry[0], words = entry[1];
    for (const w of words) {
      if (/^[A-Z]{2,3}$/.test(w)) {
        if (codeRegex(w).test(name)) return label;
      } else if (lower.indexOf(w.toLowerCase()) >= 0) {
        return label;
      }
    }
  }
  return OTHER_REGION;
}

function multiplierOf(name) {
  let m = name.match(/倍率\s*[:：]?\s*(\d+(?:\.\d+)?)/)
    || name.match(/(?:^|[\s\-_/[(（·])[x×](\d+(?:\.\d+)?)/i)
    || name.match(/(\d+(?:\.\d+)?)x(?![a-z])/i)
    || name.match(/(\d+(?:\.\d+)?)倍(?!速)/i);
  const v = m ? parseFloat(m[1]) : 1;
  return Number.isFinite(v) && v > 0 ? v : 1;
}

function isResidential(name) {
  return /家宽|住宅|家庭宽带|residential/i.test(name);
}

function udpScore(n) {
  if (n.udp === false || n.type === "http") return 0;
  if (n.udp === true) return 2;
  if (["hysteria", "hysteria2", "tuic", "wireguard", "anytls", "vless", "vmess", "trojan"].indexOf(n.type) >= 0) return 2;
  return 1;
}

function ruleSetProvider(path, behavior) {
  return {
    type: "http",
    behavior: behavior,
    format: "mrs",
    url: RULE_BASE + "/" + path,
    path: "./ruleset/" + path.replace(/\//g, "-"),
    interval: 86400,
    "etag-support": true,
    proxy: "DIRECT"
  };
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------
function main(params) {
  if (!params || !Array.isArray(params.proxies) || params.proxies.length === 0) {
    throw new Error("Subscription override: no usable proxies (flat proxies array required)");
  }

  const RESERVED = new Set(["DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "PASS",
    "主代理", "静态", "国内流量", "兜底", "自动选择", "家宽节点", "低倍率节点", "高倍率节点",
    OTHER_REGION].concat(SERVICES.map(function (s) { return s[0]; }))
    .concat(REGIONS.map(function (r) { return r[0]; })));

  const nodes = [];
  const meta = new Map();
  const seenExact = new Set();
  const usedNames = new Set();
  const rename = new Map();

  for (const raw of params.proxies) {
    if (!raw || typeof raw !== "object") continue;
    const node = normalizeNode(raw);
    if (!isValidNode(node)) continue;

    const exact = JSON.stringify(canonical(node));
    if (seenExact.has(exact)) continue;
    seenExact.add(exact);

    const origName = node.name;
    let name = RESERVED.has(origName) ? origName + " 节点" : origName;
    if (usedNames.has(name)) {
      let i = 2;
      while (usedNames.has(name + " #" + i)) i++;
      name = name + " #" + i;
    }
    usedNames.add(name);
    rename.set(origName, name);
    node.name = name;

    meta.set(name, {
      region: regionOf(name),
      mult: multiplierOf(name),
      residential: isResidential(name),
      udp: udpScore(node)
    });
    nodes.push(node);
  }

  if (!nodes.length) throw new Error("Subscription override: no usable node after filtering");

  // dialer-proxy references follow renamed names
  for (const n of nodes) {
    if (n["dialer-proxy"]) {
      const t = rename.get(n["dialer-proxy"]);
      if (t && t !== n.name) n["dialer-proxy"] = t; else delete n["dialer-proxy"];
    }
  }

  const names = nodes.map(function (n) { return n.name; });
  const byRegion = new Map();
  for (const n of nodes) {
    const r = meta.get(n.name).region;
    if (!byRegion.has(r)) byRegion.set(r, []);
    byRegion.get(r).push(n.name);
  }

  function rankRegion(r) {
    const i = REGION_PREF.indexOf(r);
    if (i >= 0) return i;
    if (r === CN_REGION) return 900;
    if (r === OTHER_REGION) return 999;
    return 100;
  }
  const regionNames = Array.from(byRegion.keys()).sort(function (a, b) {
    return rankRegion(a) - rankRegion(b) || a.localeCompare(b);
  });

  // Auto-pool member filter: prefer cheap (multiplier <= 1) and UDP-capable,
  // fall back to full list so a pool never ends up empty.
  function poolMembers(list) {
    const cheap = list.filter(function (n) { return meta.get(n).mult <= 1; });
    const base = cheap.length ? cheap : list;
    const udpOk = base.filter(function (n) { return meta.get(n).udp > 0; });
    return udpOk.length ? udpOk : base;
  }

  const groups = [];

  // Region groups: hidden auto pool + select shell for manual pinning.
  for (const r of regionNames) {
    const all = byRegion.get(r);
    const autoName = r + "·自动";
    groups.push({
      name: autoName, type: "url-test", proxies: poolMembers(all), hidden: true,
      url: TEST_URL, interval: 600, tolerance: 50, lazy: true, timeout: 5000,
      "max-failed-times": 3, "expected-status": 200, "empty-fallback": "REJECT", "exclude-type": "DIRECT"
    });
    groups.push({ name: r, type: "select", proxies: [autoName].concat(all), hidden: true });
  }

  const lowNodes = names.filter(function (n) {
    return meta.get(n).mult < 1 || (/低倍/.test(n) && meta.get(n).mult <= 1);
  });
  const premiumNodes = names.filter(function (n) {
    return meta.get(n).mult > 1 || (/高倍/.test(n) && meta.get(n).mult >= 1);
  });
  const residentialNodes = names.filter(function (n) { return meta.get(n).residential; });
  const overseas = names.filter(function (n) { return meta.get(n).region !== CN_REGION; });

  if (lowNodes.length) groups.push({ name: "低倍率自动", type: "url-test", proxies: poolMembers(lowNodes), hidden: true, url: TEST_URL, interval: 600, lazy: true });
  if (premiumNodes.length) groups.push({ name: "高倍率自动", type: "url-test", proxies: premiumNodes, hidden: true, url: TEST_URL, interval: 600, lazy: true });
  if (residentialNodes.length) groups.push({ name: "家宽自动", type: "url-test", proxies: poolMembers(residentialNodes), hidden: true, url: TEST_URL, interval: 600, lazy: true });
  groups.push({ name: "自动选择", type: "url-test", proxies: poolMembers(overseas.length ? overseas : names), hidden: true, url: TEST_URL, interval: 600, lazy: true });

  const poolOptions = ["自动选择"]
    .concat(residentialNodes.length ? ["家宽节点"] : [])
    .concat(lowNodes.length ? ["低倍率节点"] : [])
    .concat(premiumNodes.length ? ["高倍率节点"] : [])
    .concat(["静态"]);

  // Main proxy select
  groups.push({ name: "主代理", type: "select", proxies: regionNames.concat(poolOptions), url: TEST_URL });

  // Static group: every node, ordered by region preference
  const staticOrder = names.slice().sort(function (a, b) {
    return rankRegion(meta.get(a).region) - rankRegion(meta.get(b).region) || a.localeCompare(b, "zh");
  });
  groups.push({ name: "静态", type: "select", proxies: staticOrder, url: TEST_URL });

  // Domestic traffic: DIRECT first, optional CN region group and CN nodes
  const cnNodes = byRegion.get(CN_REGION) || [];
  groups.push({
    name: "国内流量", type: "select",
    proxies: ["DIRECT"].concat(cnNodes.length ? [CN_REGION].concat(cnNodes) : []),
    url: "https://www.baidu.com/"
  });

  const appMembers = ["主代理"].concat(regionNames).concat(poolOptions);

  // Service groups: preferred region when present, otherwise main proxy + regions.
  for (const svc of SERVICES) {
    const svcName = svc[0], test = svc[2] ? svc[1] : null, pref = svc[2];
    const def = pref.filter(function (r) { return regionNames.indexOf(r) >= 0; })[0];
    const members = def
      ? [def, "主代理"].concat(regionNames.filter(function (r) { return r !== def; })).concat(poolOptions)
      : appMembers.slice();
    groups.push({ name: svcName, type: "select", proxies: Array.from(new Set(members)), url: test || undefined });
  }

  if (lowNodes.length) groups.push({ name: "低倍率节点", type: "select", proxies: ["低倍率自动"].concat(lowNodes), url: TEST_URL });
  if (premiumNodes.length) groups.push({ name: "高倍率节点", type: "select", proxies: ["高倍率自动"].concat(premiumNodes), url: TEST_URL });
  if (residentialNodes.length) groups.push({ name: "家宽节点", type: "select", proxies: ["家宽自动"].concat(residentialNodes), url: TEST_URL });

  groups.push({ name: "兜底", type: "select", proxies: appMembers, url: TEST_URL });
  groups.push({
    name: "GLOBAL", type: "select", hidden: true,
    proxies: ["主代理", "静态", "国内流量"].concat(SERVICES.map(function (s) { return s[0]; })).concat(["兜底"]).concat(regionNames)
  });

  // -------------------------------------------------------------------------
  // Rules
  // -------------------------------------------------------------------------
  const rules = [
    "RULE-SET,private-site,DIRECT",
    "RULE-SET,private-ip,DIRECT,no-resolve",
    // Telegram DC bare IPs (calls / uploads carry no domain)
    "IP-CIDR,149.154.160.0/20,Telegram,no-resolve",
    "IP-CIDR,91.108.4.0/22,Telegram,no-resolve",
    "IP-CIDR,91.108.8.0/21,Telegram,no-resolve",
    "IP-CIDR,91.108.16.0/21,Telegram,no-resolve",
    "IP-CIDR,91.108.56.0/22,Telegram,no-resolve",
    "IP-CIDR,95.161.64.0/20,Telegram,no-resolve",
    "IP-CIDR,185.76.151.0/24,Telegram,no-resolve",
    "IP-CIDR,91.105.192.0/23,Telegram,no-resolve",
    "IP-CIDR6,2001:67c:4e8::/48,Telegram,no-resolve",
    "IP-CIDR6,2001:b28:f23c::/47,Telegram,no-resolve",
    "IP-CIDR6,2001:b28:f23f::/48,Telegram,no-resolve",
    "IP-CIDR6,2a0a:f280::/32,Telegram,no-resolve",
    // System captive portals and NTP stay direct
    "DOMAIN-SUFFIX,push.apple.com,DIRECT",
    "DOMAIN,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DST-PORT,123,DIRECT"
  ];

  FINANCE_DOMAINS.forEach(function (d) { rules.push("DOMAIN-SUFFIX," + d + ",国内流量"); });

  rules.push("RULE-SET,ads,REJECT");

  // CN traffic direct
  rules.push(
    "DOMAIN-SUFFIX,google.cn,Google",
    "DOMAIN-SUFFIX,googleapis.cn,Google",
    "DOMAIN-SUFFIX,gstatic.cn,Google",
    "DOMAIN-SUFFIX,cn,国内流量",
    "RULE-SET,geolocation-cn,国内流量",
    "RULE-SET,cn-site,国内流量",
    "RULE-SET,apple-cn,国内流量",
    "RULE-SET,microsoft-cn,国内流量",
    "RULE-SET,games-cn,国内流量",
    "RULE-SET,games-download-cn,国内流量",
    "RULE-SET,cn-ip,国内流量,no-resolve"
  );

  // Service IP rule sets
  SERVICES.forEach(function (svc) {
    const ipSet = svc[5];
    if (ipSet) {
      const owner = SERVICES.filter(function (s) { return s[5] === ipSet; })[0];
      rules.push("RULE-SET," + ipSet + "," + owner[0] + ",no-resolve");
    }
  });

  // Explicit domains: AI and YouTube before Google so their subdomains are
  // not swallowed by broad Google rules; remaining services follow.
  const explicitOrder = ["AI", "YouTube", "Google"].concat(
    SERVICES.map(function (s) { return s[0]; }).filter(function (n) { return ["AI", "YouTube", "Google"].indexOf(n) < 0; })
  );
  explicitOrder.forEach(function (name) {
    const domains = SERVICE_DOMAIN_MAP.get(name) || [];
    domains.forEach(function (d) { rules.push("DOMAIN-SUFFIX," + d + "," + name); });
  });

  // Service site rule sets
  SERVICES.forEach(function (svc) {
    const siteSet = svc[4];
    if (siteSet) rules.push("RULE-SET," + siteSet + "," + svc[0]);
  });

  // Process rules last: only connections with no matched domain / IP inspect process.
  PROCESS_RULES.forEach(function (pr) { rules.push("PROCESS-NAME," + pr[0] + "," + pr[1]); });

  // UDP reject before MATCH (otherwise this rule would be unreachable).
  rules.push("NETWORK,UDP,REJECT");
  rules.push("MATCH,兜底");

  // Rule providers
  const providers = {
    "private-site": ruleSetProvider("geosite/private.mrs", "domain"),
    "private-ip": ruleSetProvider("geoip/private.mrs", "ipcidr"),
    "ads": ruleSetProvider("geosite/category-ads-all.mrs", "domain"),
    "geolocation-cn": ruleSetProvider("geosite/geolocation-cn.mrs", "domain"),
    "cn-site": ruleSetProvider("geosite/cn.mrs", "domain"),
    "apple-cn": ruleSetProvider("geosite/apple@cn.mrs", "domain"),
    "microsoft-cn": ruleSetProvider("geosite/microsoft@cn.mrs", "domain"),
    "games-cn": ruleSetProvider("geosite/category-games@cn.mrs", "domain"),
    "games-download-cn": ruleSetProvider("geosite/category-game-platforms-download@cn.mrs", "domain"),
    "cn-ip": ruleSetProvider("geoip/cn.mrs", "ipcidr"),
    "fakeip-filter": ruleSetProvider("geosite/fakeip-filter.mrs", "domain")
  };
  Object.keys(SITE_SET_PATHS).forEach(function (k) { providers[k] = ruleSetProvider(SITE_SET_PATHS[k], "domain"); });
  Object.keys(IP_SET_PATHS).forEach(function (k) { providers[k] = ruleSetProvider(IP_SET_PATHS[k], "ipcidr"); });

  const out = {
    mode: "rule",
    "log-level": "warning",
    ipv6: true,
    "unified-delay": true,
    "tcp-concurrent": true,
    "keep-alive-interval": 45,
    "keep-alive-idle": 45,
    "find-process-mode": "strict",
    profile: { "store-selected": true, "store-fake-ip": true },
    ntp: { enable: true, "write-to-system": false, server: "ntp.aliyun.com", port: 123, interval: 360 },
    hosts: {
      "dns.google": ["8.8.8.8", "8.8.4.4"],
      "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
      "doh.pub": ["1.12.12.12", "120.53.53.53"],
      "dns.alidns.com": ["223.5.5.5", "223.6.6.6"]
    },
    proxies: nodes,
    "proxy-groups": groups,
    "rule-providers": providers,
    rules: rules,
    dns: {
      enable: true,
      ipv6: true,
      "enhanced-mode": "fake-ip",
      "cache-algorithm": "arc",
      "use-hosts": true,
      "use-system-hosts": true,
      "fake-ip-range": "198.18.0.1/15",
      "fake-ip-range6": "2001:2::1/48",
      "fake-ip-filter": ["rule-set:cn-site", "rule-set:private-site", "rule-set:fakeip-filter",
        "*.lan", "*.local", "+.home.arpa", "+.msftconnecttest.com", "+.msftncsi.com",
        "captive.apple.com", "+.ntp.org", "time.apple.com", "time.windows.com"]
        .concat(FINANCE_DOMAINS.map(function (d) { return "+." + d; })),
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: ["https://1.1.1.1/dns-query#主代理", "https://8.8.8.8/dns-query#主代理"],
      "proxy-server-nameserver": ["223.5.5.5#DIRECT", "119.29.29.29#DIRECT"],
      "direct-nameserver": ["223.5.5.5#DIRECT", "119.29.29.29#DIRECT"],
      "direct-nameserver-follow-policy": true,
      "nameserver-policy": {
        "rule-set:cn-site": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
        "+.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
        "rule-set:private-site": ["system"]
      }
    }
  };

  // Preserve DNS / hosts entries that match subscription node servers.
  const origDns = (params && params.dns) || {};
  const nodeServers = nodes.map(function (n) { return n.server.toLowerCase(); })
    .filter(function (x) { return x && !/^[0-9.]+$/.test(x) && x.indexOf(":") < 0; });
  const matchNode = function (key) {
    const k = String(key).replace(/^\+\./, "").replace(/^\./, "").toLowerCase();
    return nodeServers.some(function (sv) { return sv === k || sv.indexOf("." + k) === sv.length - k.length - 1 || k.indexOf("." + sv) === k.length - sv.length - 1; });
  };
  const privPolicy = {};
  [origDns["nameserver-policy"], origDns["proxy-server-nameserver-policy"]].forEach(function (src) {
    if (src && typeof src === "object") {
      Object.keys(src).forEach(function (k) { if (matchNode(k)) privPolicy[k] = src[k]; });
    }
  });
  if (Object.keys(privPolicy).length) out.dns["proxy-server-nameserver-policy"] = privPolicy;

  if (params.hosts && typeof params.hosts === "object") {
    Object.keys(params.hosts).forEach(function (k) {
      if (matchNode(k) && !(k in out.hosts)) out.hosts[k] = params.hosts[k];
    });
  }

  return out;
}

if (typeof module !== "undefined") module.exports = main;
