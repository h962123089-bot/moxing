const FOREIGN_GROUP = "国外出口";
const DOMESTIC_GROUP = "国内出口";
const FOREIGN_AUTO_GROUP = "国外出口·自动";
const DOMESTIC_AUTO_GROUP = "国内出口·自动";
const TEST_URL = "https://www.apple.com/library/test/success.html";
const ICON_BASE = "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color";
const RULE_BASE = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";

const ICONS = {
  foreign: `${ICON_BASE}/Global.png`,
  domestic: `${ICON_BASE}/China_Map.png`,
  auto: `${ICON_BASE}/Auto.png`,
};

const FINANCE_DOMAINS = [
  "icbc.com.cn", "ccb.com", "abchina.com", "bankcomm.com", "boc.cn",
  "psbc.com", "cmbchina.com", "spdb.com.cn", "cib.com.cn", "cebbank.com",
  "cmbc.com.cn", "citicbank.com", "pingan.com", "hxb.com.cn", "cgbchina.com.cn",
  "bankofbeijing.com.cn", "bankofshanghai.com", "jsbchina.cn", "nbcb.com.cn",
  "hzbank.com.cn", "njcb.com.cn", "unionpay.com", "95516.com",
  "alipay.com", "tenpay.com", "mybank.cn", "webank.com",
];

const DOMESTIC_PATTERN = /🇨🇳|中国大陆|国内|回国|大陆|China Mainland|Mainland China|青海|Qinghai|西宁|Xining|云南|Yunnan|内蒙古|内蒙|Inner Mongolia|湖北|Hubei|湖南|Hunan|河北|Hebei|河南|Henan|山东|Shandong|山西|Shanxi|陕西|Shaanxi|安徽|Anhui|江西|Jiangxi|辽宁|Liaoning|吉林|Jilin|黑龙江|Heilongjiang|江苏|Jiangsu|浙江|Zhejiang|广东|Guangdong|广西|Guangxi|四川|Sichuan|贵州|Guizhou|海南|Hainan|甘肃|Gansu|宁夏|Ningxia|新疆|Xinjiang|西藏|Tibet|福建|Fujian|北京|Beijing|上海|Shanghai|广州|Guangzhou|深圳|Shenzhen|成都|Chengdu|杭州|Hangzhou|南京|Nanjing|武汉|Wuhan|西安|Xi'an|重庆|Chongqing|天津|Tianjin|苏州|Suzhou|长沙|Changsha|郑州|Zhengzhou|青岛|Qingdao|厦门|Xiamen|昆明|Kunming|大连|Dalian|宁波|Ningbo|合肥|Hefei|福州|Fuzhou|哈尔滨|Harbin|济南|Jinan|沈阳|Shenyang|长春|Changchun|石家庄|Shijiazhuang|太原|Taiyuan|南昌|Nanchang|贵阳|Guiyang|南宁|Nanning|兰州|Lanzhou|海口|Haikou|乌鲁木齐|Urumqi|呼和浩特|Hohhot|银川|Yinchuan|拉萨|Lhasa|东莞|Dongguan|佛山|Foshan|珠海|Zhuhai|中山|Zhongshan|惠州|Huizhou/i;
const QINGHAI_PATTERN = /青海|Qinghai|西宁|Xining/i;
const JUNK_PATTERN = /官网|官方|订阅|购买|续费|剩余|到期|过期|流量|备用|邮箱|客服|联系|工单|邀请|返利|群组|频道|公告|说明|教程|重置|套餐|余额|expire|traffic|subscription|official/i;

const SUPPORTED_TYPES = new Set([
  "ss", "ssr", "vmess", "vless", "trojan", "anytls", "snell",
  "hysteria", "hysteria2", "tuic", "shadowquic", "mieru",
  "wireguard", "openvpn", "masque", "naive", "gost-relay",
  "ssh", "socks5", "http",
]);

const REQUIRED_FIELDS = {
  ss: ["cipher", "password"],
  ssr: ["cipher", "password", "protocol", "obfs"],
  vmess: ["uuid"],
  vless: ["uuid"],
  trojan: ["password"],
  hysteria2: ["password"],
  tuic: ["uuid", "password"],
  anytls: ["password"],
  snell: ["psk"],
  mieru: ["password"],
  wireguard: ["private-key"],
  ssh: ["username"],
};

const BOOLEAN_FIELDS = new Set([
  "udp", "tls", "skip-cert-verify", "tfo", "mptcp", "udp-over-tcp",
  "fast-open", "insecure", "disable-sni", "reduce-rtt", "enable",
  "allow-insecure",
]);

const NUMBER_FIELDS = new Set([
  "port", "alterId", "version", "routing-mark", "heartbeat-interval",
  "mtu", "recv-window", "send-window", "max-early-data",
  "initial-window-size", "max-connections", "min-streams", "max-streams",
]);

const STRING_FIELDS = new Set([
  "name", "type", "server", "username", "password", "uuid", "psk",
  "auth-str", "private-key", "public-key", "pre-shared-key", "token",
  "cipher", "protocol", "obfs", "network", "flow", "servername", "sni",
  "client-fingerprint", "fingerprint", "certificate", "short-id",
  "path", "host", "Host",
]);

const PROCESS_RULES = [
  ["com.tencent.mm", DOMESTIC_GROUP],
  ["com.tencent.mobileqq", DOMESTIC_GROUP],
  ["com.eg.android.AlipayGphone", DOMESTIC_GROUP],
  ["com.taobao.taobao", DOMESTIC_GROUP],
  ["com.jingdong.app.mall", DOMESTIC_GROUP],
  ["com.xunmeng.pinduoduo", DOMESTIC_GROUP],
  ["com.ss.android.ugc.aweme", DOMESTIC_GROUP],
  ["tv.danmaku.bili", DOMESTIC_GROUP],
  ["com.xingin.xhs", DOMESTIC_GROUP],
  ["com.sankuai.meituan", DOMESTIC_GROUP],
  ["me.ele", DOMESTIC_GROUP],
  ["com.autonavi.minimap", DOMESTIC_GROUP],
  ["com.baidu.BaiduMap", DOMESTIC_GROUP],
  ["com.baidu.searchbox", DOMESTIC_GROUP],
  ["com.netease.cloudmusic", DOMESTIC_GROUP],
  ["com.tencent.qqmusic", DOMESTIC_GROUP],
  ["com.qiyi.video", DOMESTIC_GROUP],
  ["com.tencent.qqlive", DOMESTIC_GROUP],
  ["com.youku.phone", DOMESTIC_GROUP],
  ["com.hunantv.imgo.activity", DOMESTIC_GROUP],
  ["com.unionpay", DOMESTIC_GROUP],
  ["com.icbc", DOMESTIC_GROUP],
  ["com.chinamworld.main", DOMESTIC_GROUP],
  ["com.android.bankabc", DOMESTIC_GROUP],
  ["cmb.pb", DOMESTIC_GROUP],
  ["com.yitong.mbank.psbc", DOMESTIC_GROUP],
  ["com.openai.chatgpt", FOREIGN_GROUP],
  ["com.anthropic.claude", FOREIGN_GROUP],
  ["com.google.android.apps.bard", FOREIGN_GROUP],
  ["ai.x.grok", FOREIGN_GROUP],
  ["com.microsoft.copilot", FOREIGN_GROUP],
  ["ai.perplexity.app.android", FOREIGN_GROUP],
  ["com.google.android.youtube", FOREIGN_GROUP],
  ["com.netflix.mediaclient", FOREIGN_GROUP],
  ["com.zhiliaoapp.musically", FOREIGN_GROUP],
  ["com.ss.android.ugc.trill", FOREIGN_GROUP],
  ["com.spotify.music", FOREIGN_GROUP],
  ["org.telegram.messenger", FOREIGN_GROUP],
  ["org.telegram.messenger.web", FOREIGN_GROUP],
  ["org.telegram.messenger.beta", FOREIGN_GROUP],
  ["com.twitter.android", FOREIGN_GROUP],
  ["com.discord", FOREIGN_GROUP],
  ["com.instagram.android", FOREIGN_GROUP],
  ["com.instagram.barcelona", FOREIGN_GROUP],
  ["com.facebook.katana", FOREIGN_GROUP],
  ["com.facebook.lite", FOREIGN_GROUP],
  ["com.facebook.orca", FOREIGN_GROUP],
  ["com.whatsapp", FOREIGN_GROUP],
  ["com.whatsapp.w4b", FOREIGN_GROUP],
  ["com.reddit.frontpage", FOREIGN_GROUP],
  ["com.snapchat.android", FOREIGN_GROUP],
  ["com.pinterest", FOREIGN_GROUP],
  ["com.linkedin.android", FOREIGN_GROUP],
  ["com.valvesoftware.android.steam.community", FOREIGN_GROUP],
  ["com.github.android", FOREIGN_GROUP],
  ["com.android.vending", FOREIGN_GROUP],
  ["com.google.android.gms", FOREIGN_GROUP],
  ["com.google.android.gms.persistent", FOREIGN_GROUP],
  ["com.google.android.gms.unstable", FOREIGN_GROUP],
  ["com.google.android.gsf", FOREIGN_GROUP],
  ["com.google.android.gm", FOREIGN_GROUP],
  ["com.google.android.apps.docs", FOREIGN_GROUP],
  ["com.google.android.apps.maps", FOREIGN_GROUP],
  ["com.google.android.apps.photos", FOREIGN_GROUP],
  ["com.google.android.googlequicksearchbox", FOREIGN_GROUP],
];

function normalizeValue(value) {
  if (Array.isArray(value)) {
    value.forEach(normalizeValue);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string" && BOOLEAN_FIELDS.has(key)) {
      const text = item.trim().toLowerCase();
      if (text === "true") value[key] = true;
      if (text === "false") value[key] = false;
    } else if (
      typeof item === "string" &&
      NUMBER_FIELDS.has(key) &&
      item.trim() !== "" &&
      Number.isFinite(Number(item))
    ) {
      value[key] = Number(item);
    } else if (
      item !== undefined &&
      item !== null &&
      typeof item !== "string" &&
      typeof item !== "object" &&
      STRING_FIELDS.has(key)
    ) {
      value[key] = String(item);
    } else {
      normalizeValue(item);
    }
  }
}

function normalizeNode(raw) {
  const node = JSON.parse(JSON.stringify(raw));
  normalizeValue(node);
  node.name = String(node.name || "")
    .replace(/[​-‏﻿­]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  node.type = String(node.type || "").trim().toLowerCase();
  node.server = String(node.server || "").trim();
  if (node.port !== undefined) node.port = Number(node.port);
  if (typeof node.alpn === "string") {
    node.alpn = node.alpn.split(",").map((item) => item.trim()).filter(Boolean);
  }
  if (node["reality-opts"] && String(node.network || "").toLowerCase() === "ws") {
    delete node["reality-opts"];
    delete node.flow;
  }
  for (const field of ["tun", "external-ui", "external-ui-url", "mixed-port", "external-controller"]) {
    delete node[field];
  }
  return node;
}

function serverAddress(node) {
  if (node.server) return node.server;
  if (node.type === "wireguard" && Array.isArray(node.peers) && node.peers[0]) {
    return String(node.peers[0].server || "").trim();
  }
  return "";
}

function hasKeptIp(node) {
  const match = serverAddress(node).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const parts = match.slice(1).map(Number);
  return parts.every((part) => part >= 0 && part <= 255) && parts[0] >= 100 && parts[0] <= 999;
}

function isUsableNode(node) {
  if (!node.name || !SUPPORTED_TYPES.has(node.type)) return false;
  if (!hasKeptIp(node)) return false;
  if (!/[0-9A-Za-z一-鿿]/.test(node.name)) return false;
  if (JUNK_PATTERN.test(node.name)) return false;
  const port = node.type === "wireguard" && Array.isArray(node.peers) && node.peers[0]
    ? Number(node.peers[0].port)
    : Number(node.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  if (node.type === "hysteria") {
    const auth = node["auth-str"] ?? node.auth_str ?? node.password;
    if (auth === undefined || auth === null || String(auth).trim() === "") return false;
  } else {
    const required = REQUIRED_FIELDS[node.type] || [];
    if (required.some((field) => node[field] === undefined || node[field] === null || String(node[field]).trim() === "")) {
      return false;
    }
  }
  if (node.type === "wireguard" && !node["public-key"] && !Array.isArray(node.peers)) return false;
  return true;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, canonical(value[key])]),
    );
  }
  return value;
}

function autoGroup(name, members) {
  return {
    name,
    type: "url-test",
    proxies: members.length ? members : ["REJECT"],
    icon: ICONS.auto,
    hidden: true,
    url: TEST_URL,
    interval: 600,
    tolerance: 50,
    lazy: true,
    timeout: 5000,
    "max-failed-times": 3,
    "expected-status": "200-503",
    "empty-fallback": "REJECT",
  };
}

function selectGroup(name, members, icon) {
  return {
    name,
    type: "select",
    proxies: [...new Set(members)],
    icon,
    url: TEST_URL,
    "empty-fallback": "REJECT",
  };
}

function ruleSet(path, behavior) {
  return {
    type: "http",
    behavior,
    format: "mrs",
    url: `${RULE_BASE}/${path}`,
    path: `./ruleset/${path.replace(/\//g, "-")}`,
    interval: 86400,
    "etag-support": true,
    proxy: "DIRECT",
  };
}

function main(params) {
  if (!params || !Array.isArray(params.proxies) || params.proxies.length === 0) {
    throw new Error("订阅里没有可用节点，需要平铺 proxies 格式");
  }

  const reservedNames = new Set([
    "DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "PASS", "COMPATIBLE",
    FOREIGN_GROUP, DOMESTIC_GROUP, FOREIGN_AUTO_GROUP, DOMESTIC_AUTO_GROUP,
  ]);
  const nodes = [];
  const seen = new Set();
  const usedNames = new Set();
  const renamed = new Map();

  for (const raw of params.proxies) {
    if (!raw || typeof raw !== "object") continue;
    const node = normalizeNode(raw);
    if (!isUsableNode(node)) continue;
    const exact = JSON.stringify(canonical(node));
    if (seen.has(exact)) continue;
    seen.add(exact);
    const originalName = node.name;
    let name = reservedNames.has(originalName) ? `${originalName} 节点` : originalName;
    if (usedNames.has(name)) {
      let index = 2;
      while (usedNames.has(`${name} #${index}`)) index += 1;
      name = `${name} #${index}`;
    }
    usedNames.add(name);
    node.name = name;
    if (!renamed.has(originalName)) renamed.set(originalName, name);
    nodes.push(node);
  }

  if (!nodes.length) {
    throw new Error("过滤后没有可用节点，仅保留服务器 IP 首段为 100-999 的节点");
  }

  for (const node of nodes) {
    const dialer = typeof node["dialer-proxy"] === "string"
      ? node["dialer-proxy"].trim()
      : node["dialer-proxy"];
    const target = dialer ? renamed.get(dialer) : null;
    if (target && target !== node.name) {
      node["dialer-proxy"] = target;
    } else {
      delete node["dialer-proxy"];
    }
  }

  const domesticNodes = nodes
    .filter((node) => DOMESTIC_PATTERN.test(node.name))
    .map((node) => node.name);
  const foreignNodes = nodes
    .filter((node) => !DOMESTIC_PATTERN.test(node.name))
    .map((node) => node.name);
  const qinghaiNodes = domesticNodes.filter((name) => QINGHAI_PATTERN.test(name));
  const otherDomesticNodes = domesticNodes.filter((name) => !QINGHAI_PATTERN.test(name));

  const groups = [
    autoGroup(FOREIGN_AUTO_GROUP, foreignNodes),
    autoGroup(DOMESTIC_AUTO_GROUP, domesticNodes),
    selectGroup(FOREIGN_GROUP, [FOREIGN_AUTO_GROUP, ...foreignNodes], ICONS.foreign),
    selectGroup(
      DOMESTIC_GROUP,
      [DOMESTIC_AUTO_GROUP, ...qinghaiNodes, ...otherDomesticNodes],
      ICONS.domestic,
    ),
  ];

  const rules = [
    "RULE-SET,private-site,DIRECT",
    "RULE-SET,private-ip,DIRECT,no-resolve",
    `IP-CIDR,149.154.160.0/20,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,91.108.4.0/22,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,91.108.8.0/21,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,91.108.16.0/21,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,91.108.56.0/22,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,95.161.64.0/20,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,185.76.151.0/24,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR,91.105.192.0/23,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR6,2001:67c:4e8::/48,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR6,2001:b28:f23c::/47,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR6,2001:b28:f23f::/48,${FOREIGN_GROUP},no-resolve`,
    `IP-CIDR6,2a0a:f280::/32,${FOREIGN_GROUP},no-resolve`,
    "DOMAIN-SUFFIX,push.apple.com,DIRECT",
    "DOMAIN,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DST-PORT,123,DIRECT",
    ...FINANCE_DOMAINS.map((domain) => `DOMAIN-SUFFIX,${domain},${DOMESTIC_GROUP}`),
    "RULE-SET,ads,REJECT",
    `DOMAIN-SUFFIX,cn,${DOMESTIC_GROUP}`,
    `RULE-SET,geolocation-cn,${DOMESTIC_GROUP}`,
    `RULE-SET,cn-site,${DOMESTIC_GROUP}`,
    `RULE-SET,apple-cn,${DOMESTIC_GROUP}`,
    `RULE-SET,microsoft-cn,${DOMESTIC_GROUP}`,
    `RULE-SET,games-cn,${DOMESTIC_GROUP}`,
    `RULE-SET,games-download-cn,${DOMESTIC_GROUP}`,
    `RULE-SET,cn-ip,${DOMESTIC_GROUP},no-resolve`,
    ...PROCESS_RULES.map(([processName, group]) => `PROCESS-NAME,${processName},${group}`),
    `MATCH,${FOREIGN_GROUP}`,
  ];

  const providers = {
    "private-site": ruleSet("geosite/private.mrs", "domain"),
    "private-ip": ruleSet("geoip/private.mrs", "ipcidr"),
    ads: ruleSet("geosite/category-ads-all.mrs", "domain"),
    "geolocation-cn": ruleSet("geosite/geolocation-cn.mrs", "domain"),
    "cn-site": ruleSet("geosite/cn.mrs", "domain"),
    "apple-cn": ruleSet("geosite/apple@cn.mrs", "domain"),
    "microsoft-cn": ruleSet("geosite/microsoft@cn.mrs", "domain"),
    "games-cn": ruleSet("geosite/category-games@cn.mrs", "domain"),
    "games-download-cn": ruleSet("geosite/category-game-platforms-download@cn.mrs", "domain"),
    "cn-ip": ruleSet("geoip/cn.mrs", "ipcidr"),
    "fakeip-filter": ruleSet("geosite/fakeip-filter.mrs", "domain"),
  };

  return {
    mode: "rule",
    "log-level": "warning",
    ipv6: true,
    "unified-delay": true,
    "tcp-concurrent": true,
    "keep-alive-interval": 45,
    "keep-alive-idle": 45,
    "find-process-mode": "strict",
    profile: {
      "store-selected": true,
      "store-fake-ip": true,
    },
    ntp: {
      enable: true,
      "write-to-system": false,
      server: "ntp.aliyun.com",
      port: 123,
      interval: 360,
    },
    hosts: {
      "services.googleapis.cn": "services.googleapis.com",
      "dns.google": ["8.8.8.8", "8.8.4.4"],
      "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
      "doh.pub": ["1.12.12.12", "120.53.53.53"],
      "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
      "+.mcdn.bilivideo.com": ["0.0.0.0"],
      "+.mcdn.bilivideo.cn": ["0.0.0.0"],
      "+.edge.mountaintoys.cn": ["0.0.0.0"],
      "+.h2.smtcdns.net": ["0.0.0.0"],
    },
    tun: {
      enable: true,
      "auto-route": true,
      "strict-route": true,
      "auto-detect-interface": true,
      "congestion-controller": "bbr",
      "dns-hijack": ["any:53", "tcp://any:53"],
    },
    proxies: nodes,
    "proxy-groups": groups,
    "rule-providers": providers,
    rules,
    dns: {
      enable: true,
      ipv6: true,
      "enhanced-mode": "fake-ip",
      "cache-algorithm": "arc",
      "use-hosts": true,
      "use-system-hosts": true,
      "respect-rules": false,
      "prefer-h3": false,
      "fake-ip-range": "198.18.0.1/15",
      "fake-ip-range6": "2001:2::1/48",
      "fake-ip-filter": [
        "rule-set:cn-site",
        "rule-set:private-site",
        "rule-set:fakeip-filter",
        "+.mtalk.google.com",
        "+.fcm.googleapis.com",
        "*.lan",
        "*.local",
        "+.home.arpa",
        "+.in-addr.arpa",
        "+.ip6.arpa",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        "captive.apple.com",
        "+.ntp.org",
        "time.apple.com",
        "time.windows.com",
        "localhost.ptlogin2.qq.com",
        "+.stun.*.*",
        "+.stun.*.*.*",
        "+.srv.nintendo.net",
        "+.stun.playstation.net",
        "+.battlenet.com.cn",
        ...FINANCE_DOMAINS.map((domain) => `+.${domain}`),
      ],
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: [
        `https://1.1.1.1/dns-query#${FOREIGN_GROUP}`,
        `https://8.8.8.8/dns-query#${FOREIGN_GROUP}`,
      ],
      "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
      "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
      "direct-nameserver-follow-policy": true,
      "nameserver-policy": {
        "rule-set:cn-site": [
          `https://dns.alidns.com/dns-query#${DOMESTIC_GROUP}`,
          `https://doh.pub/dns-query#${DOMESTIC_GROUP}`,
        ],
        "+.cn": [
          `https://dns.alidns.com/dns-query#${DOMESTIC_GROUP}`,
          `https://doh.pub/dns-query#${DOMESTIC_GROUP}`,
        ],
        ...Object.fromEntries(
          FINANCE_DOMAINS.map((domain) => [
            `+.${domain}`,
            [
              `https://dns.alidns.com/dns-query#${DOMESTIC_GROUP}`,
              `https://doh.pub/dns-query#${DOMESTIC_GROUP}`,
            ],
          ]),
        ),
        "rule-set:private-site": ["system"],
      },
    },
  };
}

if (typeof module !== "undefined") module.exports = main;
