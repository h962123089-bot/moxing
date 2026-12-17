// H°21 — Concord 订阅覆写脚本（原创实现，2026-12-17 重写）
// 设计：手动选择优先。主代理选地区，应用组默认跟随主代理，地区内部自动选最快节点。
// 国内流量默认直连；订阅有国内节点时，可在「国内流量」组切到国内节点（免流用户用）。
// 分组：可见「地区·倍率」合并组，组内是国家×倍率组合池（如 香港·低倍率/香港·高倍率），内部自动选最快。
// 垃圾节点屏蔽：信息行/过期/剩余流量/官网广告/无效占位/完全重复自动过滤，不误杀正常节点。
// 用法：在支持 JS 覆写的客户端中填入本脚本链接，刷新订阅即可。

// 组图标：外部 SVG 链接（完整图案 + 安全边距，深浅界面都清晰）
const ICON_BASE = "https://raw.githubusercontent.com/h962123089-bot/moxing/main/icons";
const ICONS = {
  proxy: ICON_BASE + "/proxy.svg",
  static: ICON_BASE + "/static.svg",
  cn: ICON_BASE + "/cn.svg",
  ai: ICON_BASE + "/ai.svg",
  streaming: ICON_BASE + "/streaming.svg",
  gaming: ICON_BASE + "/gaming.svg",
  social: ICON_BASE + "/social.svg",
  dev: ICON_BASE + "/dev.svg",
  final: ICON_BASE + "/final.svg",
  regionRate: ICON_BASE + "/region-rate.svg"
};

const TEST_URL = "https://www.gstatic.com/generate_204";

// 地区识别表：[显示名, 匹配词...]，按顺序命中第一个
const REGIONS = [
  ["🇭🇰 香港", "香港", "Hong Kong", "HongKong", "HK", "HKG"],
  ["🇹🇼 台湾", "台湾", "台灣", "Taiwan", "TW", "TPE"],
  // 国内排在香港/台湾之后，避免「中国香港」「中国台湾」被误判为国内节点
  ["🇨🇳 中国大陆", "中国大陆", "国内", "回国", "大陆", "China Mainland", "Mainland China", "China", "CN",
   // 省/自治区（CN-云南、湖北BGP、内蒙01 这类只写省份的也要认）
   "云南", "Yunnan", "内蒙古", "内蒙", "Inner Mongolia", "湖北", "Hubei", "湖南", "Hunan",
   "河北", "Hebei", "河南", "Henan", "山东", "Shandong", "山西", "Shanxi", "陕西", "Shaanxi",
   "安徽", "Anhui", "江西", "Jiangxi", "辽宁", "Liaoning", "吉林", "Jilin", "黑龙江", "Heilongjiang",
   "江苏", "Jiangsu", "浙江", "Zhejiang", "广东", "Guangdong", "广西", "Guangxi", "四川", "Sichuan",
   "贵州", "Guizhou", "海南", "Hainan", "甘肃", "Gansu", "青海", "Qinghai", "宁夏", "Ningxia",
   "新疆", "Xinjiang", "西藏", "Tibet", "福建", "Fujian",
   "北京", "Beijing", "上海", "Shanghai", "广州", "Guangzhou", "深圳", "Shenzhen", "成都", "Chengdu",
   "杭州", "Hangzhou", "南京", "Nanjing", "武汉", "Wuhan", "西安", "重庆", "Chongqing", "天津", "Tianjin",
   "苏州", "Suzhou", "长沙", "Changsha", "郑州", "Zhengzhou", "青岛", "Qingdao", "厦门", "Xiamen",
   "昆明", "Kunming", "大连", "Dalian", "宁波", "Ningbo", "合肥", "Hefei", "福州", "Fuzhou",
   "哈尔滨", "Harbin", "济南", "Jinan", "沈阳", "Shenyang", "长春", "Changchun", "石家庄", "太原",
   "南昌", "贵阳", "南宁", "兰州", "海口", "乌鲁木齐", "呼和浩特", "银川", "西宁", "拉萨"],
  ["🇯🇵 日本", "日本", "Japan", "JP", "Tokyo", "东京", "東京", "Osaka", "大阪"],
  ["🇰🇷 韩国", "韩国", "韓國", "Korea", "KR", "Seoul", "首尔"],
  ["🇸🇬 新加坡", "新加坡", "Singapore", "SG", "狮城"],
  ["🇺🇸 美国", "美国", "美國", "United States", "USA", "US", "America", "Los Angeles", "洛杉矶", "San Jose", "Seattle", "西雅图", "New York", "纽约", "Chicago", "Dallas", "达拉斯"],
  ["🇬🇧 英国", "英国", "英國", "United Kingdom", "UK", "GB", "London", "伦敦"],
  ["🇩🇪 德国", "德国", "德國", "Germany", "DE", "Frankfurt", "法兰克福"],
  ["🇫🇷 法国", "法国", "法國", "France", "FR", "Paris", "巴黎"],
  ["🇳🇱 荷兰", "荷兰", "荷蘭", "Netherlands", "NL", "Amsterdam", "阿姆斯特丹"],
  ["🇨🇦 加拿大", "加拿大", "Canada", "CA", "Toronto", "多伦多", "Vancouver", "温哥华"],
  ["🇦🇺 澳大利亚", "澳大利亚", "澳洲", "Australia", "AU", "Sydney", "悉尼"],
  ["🇮🇳 印度", "印度", "India", "IN", "Mumbai", "孟买"],
  ["🇹🇭 泰国", "泰国", "泰國", "Thailand", "TH", "Bangkok", "曼谷"],
  ["🇻🇳 越南", "越南", "Vietnam", "VN"],
  ["🇲🇾 马来西亚", "马来西亚", "馬來西亞", "Malaysia", "MY", "Kuala Lumpur", "吉隆坡"],
  ["🇮🇩 印度尼西亚", "印度尼西亚", "印尼", "Indonesia", "ID", "Jakarta", "雅加达"],
  ["🇵🇭 菲律宾", "菲律宾", "菲律賓", "Philippines", "PH", "Manila", "马尼拉"],
  ["🇹🇷 土耳其", "土耳其", "Turkey", "Türkiye", "TR", "Istanbul", "伊斯坦布尔"],
  ["🇷🇺 俄罗斯", "俄罗斯", "俄羅斯", "Russia", "RU", "Moscow", "莫斯科"],
  ["🇧🇷 巴西", "巴西", "Brazil", "BR"],
  ["🇦🇪 阿联酋", "阿联酋", "阿聯酋", "UAE", "Dubai", "迪拜"],
  ["🇨🇭 瑞士", "瑞士", "Switzerland", "CH", "Zurich", "苏黎世"],
  ["🇸🇪 瑞典", "瑞典", "Sweden", "SE", "Stockholm", "斯德哥尔摩"]
];
const OTHER_REGION = "🌍 其他地区";
const CN_REGION = "🇨🇳 中国大陆";

// 垃圾节点屏蔽：只匹配明确的信息行/广告/失效表述，避免误杀
// 例：「香港不限流量」「日本流量优化」「新加坡更新版」「试用节点」都是正常节点，不会被过滤。
const JUNK_PATTERNS = [
  // 剩余/已用流量、套餐信息
  /剩余\s*(流量|時間|时间)?\s*[:：]?\s*[\d.]+\s*(gb|tb|mb|g|t)\b/i,
  /(剩余|剩餘)(流量|時間|时间)/, /(流量)(剩余|剩餘|已用|用完|不足)/,
  /(已用|總計|总计|总量|總量)(流量)?\s*[:：]?\s*[\d.]+\s*(gb|tb|mb|g|t)?\b/i,
  /套餐(到期|剩余|剩餘|信息|流量|过期|過期)/, /流量(重置|包剩余|包剩餘)/, /重置(时间|時間|日期)/,
  /\b(remaining|used|total)\s+(traffic|data|bandwidth)\b/i,
  /\b(traffic|data)\s+(remaining|used|left)\b/i,
  // 到期/过期/失效
  /(到期|过期|過期)(时间|時間|日期|日)?\s*[:：]\s*\d/, /(套餐|订阅|訂閱|账号|帳號)(到期|过期|過期)/,
  /(已|已经|已經)(到期|过期|過期|失效|下线|下線)/, /有效期(至|到|截止)/,
  /\b(expir(e|es|ed|y|ation)|valid\s+until)\b\s*[:：]?\s*\d/i,
  // 官网/网址/防失联/订阅链接
  /(官方|最新|备用|備用|防失联|防失聯)(网站|網站|网址|網址|地址|域名|链接|連結)/,
  /(官网|官網)(地址|链接|連結|域名|网址|網址)?\s*[:：]?\s+(https?:\/\/)?(www\.)?[\w-]+\.[a-z]{2,}/i,
  /(官网|官網)(地址|链接|連結|域名)/, /(订阅|訂閱)(链接|連結|地址|更新)/,
  /(请|請)?(更新|刷新)(订阅|訂閱)/, /防失联|防失聯/, /(最新|备用|備用)(网址|網址|域名)/,
  /\b(official\s+(website|site|url)|subscribe|subscription\s+(link|url|expired))\b/i,
  // 名字里带网址的一律是引流行（官网:https://…、tg群：https://t.me/…），正常节点名不会带 URL
  /https?:\/\//i, /\bwww\.[\w-]+\.[a-z]{2,}/i, /\bt\.me\//i, /\btelegram\.me\//i,
  /(官网|官網|网址|網址|域名)\s*[:：]/,
  // 社群引流：tg群/QQ群/微信群/交流群/官方频道（「香港群岛」这类地名不受影响，群后不能跟岛）
  /(tg|telegram|电报|電報|qq|微信|vx|v信|官方|交流|用户|用戶|粉丝|粉絲)\s*(群(?!岛|島)|频道|頻道|channel)/i,
  /(群聊|加群|进群|進群|入群)/,
  // 分隔行/分区标题：-----VIP CN-国内免流区-----、===香港节点===、***专线区***
  /^\s*[-=_~*#+]{2,}.*[-=_~*#+]{2,}\s*$/,
  /^\s*[-=_~*]{3,}\s*\S/, /\S\s*[-=_~*]{3,}\s*$/,
  /(免流区|专区|專區|分区|分區|分组|分組|节点区|節點區|线路区|線路區)\s*[-=_~*]*$/,
  // VIP 分隔/标题行：VIP、【VIP】、VIP专区、VIP CN-国内免流区 等
  // 正常 VIP 节点保留，如「香港 VIP 01」「VIP专线-日本01」「[VIP] 新加坡 02」
  /^\s*[-=_~*#+【\[(（]*\s*vip\s*(专区|專區|免流区|分区|分區|节点区|節點區|线路区|線路區|专线区|專線區|用户区|用戶區|会员区|會員區|节点|節點|线路|線路|专线|專線|会员|會員|用户|用戶|套餐|区|區)?\s*[-=_~*#+】\])）]*$/i,
  /\bvip\b[^\n]*(免流区|专区|專區|分区|分區|节点区|節點區|线路区|線路區|专线区|專線區)/i,
  /(免流区|专区|專區|分区|分區|节点区|節點區|线路区|線路區|专线区|專線區)[^\n]*\bvip\b/i,
  /\bvip\s*(专区|專區|免流区|分区|分區|区|區)(?![\u4e00-\u9fff])/i,
  // 广告/推广/购买续费/客服引流
  /(广告|廣告)(推广|推廣|招商|位)/, /(推广|推廣)(广告|廣告|链接|連結)/, /招商(代理|加盟)?/,
  /(立即|点击|點擊)(购买|購買|续费|續費|充值)/, /(购买|購買|续费|續費|充值)(地址|链接|連結|优惠|優惠)/,
  /(限时|限時|优惠|優惠)(活动|活動|套餐)/, /(联系|聯繫|添加)(客服|微信|qq|tg|telegram)/i,
  /(客服|售后|售後)\s*(qq|微信|tg|telegram|[:：])/i, /(加入|进|進)(tg|telegram)?\s*(群|频道|頻道)/i,
  /\b(advertisement|promotion|buy\s+now|renew\s+now|customer\s+service)\b/i,
  // 公告通知/维护失效（明确不可用）
  /(重要|维护|維護|系统|系統)?(公告|通知)\s*[:：]/, /^(公告|通知|维护|維護)([:：]|$)/,
  /(节点|節點)(维护|維護|故障|失效|下线|下線|不可用)/, /(维护|維護)中\s*[:：]?$/,
  // 纯信息占位：只有日期、只有流量数字、只有网址
  /^\s*\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2}日?\s*$/, /^\s*[\d.]+\s*(gb|tb|mb)\s*$/i,
  /^\s*(https?:\/\/)?(www\.)?[\w-]+\.(com|net|org|xyz|top|vip|cc|io|me)\s*$/i
];
// 无效占位服务器（订阅模板残留），不是真节点
const JUNK_SERVERS = ["example.com", "example.org", "your-server", "your_server",
  "127.0.0.1", "0.0.0.0", "::1", "localhost"];

// 应用分流：组名 -> {测速地址, 域名后缀列表}
const APPS = [
  { name: "AI", icon: ICONS.ai, test: "https://chatgpt.com/", domains: [
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai",
    "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "deepmind.google",
    "x.ai", "grok.com", "perplexity.ai", "deepseek.com", "copilot.microsoft.com", "huggingface.co",
    "poe.com", "character.ai", "midjourney.com", "runwayml.com", "elevenlabs.io", "cursor.com",
    "cursor.sh", "moonshot.cn", "kimi.com", "meta.ai", "mistral.ai", "cohere.com", "together.ai"
  ]},
  { name: "流媒体", icon: ICONS.streaming, test: "https://www.netflix.com/", domains: [
    "netflix.com", "nflxvideo.net", "nflximg.net", "youtube.com", "youtu.be", "googlevideo.com",
    "ytimg.com", "tiktok.com", "tiktokcdn.com", "spotify.com", "scdn.co", "disneyplus.com",
    "dssott.com", "max.com", "hbomax.com", "primevideo.com", "aiv-cdn.net", "tv.apple.com",
    "twitch.tv", "ttvnw.net", "hulu.com", "paramountplus.com", "peacocktv.com", "crunchyroll.com",
    "soundcloud.com", "vimeo.com", "dailymotion.com", "bilibili.tv"
  ]},
  { name: "游戏", icon: ICONS.gaming, test: "https://store.steampowered.com/", domains: [
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "epicgames.com", "ea.com",
    "ubisoft.com", "battle.net", "blizzard.com", "xbox.com", "xboxlive.com", "playstation.com",
    "playstation.net", "nintendo.com", "nintendo.net", "gog.com", "riotgames.com", "leagueoflegends.com",
    "roblox.com", "minecraft.net", "mojang.com", "rockstargames.com", "hoyoverse.com", "mihoyo.com"
  ]},
  { name: "社交", icon: ICONS.social, test: "https://api.telegram.org/", domains: [
    "telegram.org", "t.me", "telegram.me", "telesco.pe", "x.com", "twitter.com", "twimg.com", "discord.com",
    "discord.gg", "discord.media", "discordapp.com", "instagram.com", "cdninstagram.com",
    "facebook.com", "fbcdn.net", "whatsapp.com", "whatsapp.net", "reddit.com", "redd.it",
    "snapchat.com", "pinterest.com", "threads.net", "linkedin.com", "signal.org", "line.me", "medium.com", "quora.com"
  ]},
  { name: "开发", icon: ICONS.dev, test: "https://api.github.com/", domains: [
    "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com", "docker.com",
    "docker.io", "npmjs.com", "npmjs.org", "pypi.org", "python.org", "kernel.org", "cloudflare.com",
    "google.com", "googleapis.com", "gstatic.com", "stackoverflow.com", "jetbrains.com", "go.dev",
    "golang.org", "rust-lang.org", "apache.org", "maven.org", "gradle.org", "vercel.app", "netlify.app"
  ]}
];

// 规则集（公开规则数据，.mrs 二进制格式，3 天更新一次）
const RULE_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo";
function ruleSet(path, behavior) {
  return {
    type: "http", behavior, format: "mrs",
    url: `${RULE_BASE}/${path}`,
    path: `./ruleset/${path.replace("/", "-")}`,
    interval: 259200
  };
}

function isJunkNode(node) {
  const name = String(node.name || "").trim();
  if (!name) return true;
  // 名字里没有任何文字/数字（纯符号表情占位）
  if (!/[0-9A-Za-z\u4e00-\u9fff]/.test(name)) return true;
  if (JUNK_PATTERNS.some(re => re.test(name))) return true;
  // 结构无效：缺类型/服务器/端口，或占位服务器、直连/拒绝伪节点
  const type = String(node.type || "").toLowerCase();
  if (!type || type === "direct" || type === "reject" || type === "dns") return true;
  const server = String(node.server || "").trim().toLowerCase();
  if (!server || JUNK_SERVERS.includes(server)) return true;
  const port = Number(node.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return true;
  return false;
}

function regionOf(name) {
  for (const [label, ...words] of REGIONS) {
    for (const w of words) {
      if (/^[A-Z]{2,3}$/.test(w)) {
        // 地区代码要求独立出现，避免误伤普通单词；CN 后面不能跟数字，避免把 CN2 线路误判为国内
        const tail = w === "CN" ? "([^A-Za-z0-9]|$)" : "([^A-Za-z]|$)";
        if (new RegExp(`(^|[^A-Za-z])${w}${tail}`).test(name)) return label;
      } else if (name.toLowerCase().includes(w.toLowerCase())) {
        return label;
      }
    }
  }
  return OTHER_REGION;
}


// 倍率解析：0.5x / 1x / 2倍 / 倍率2 / x2；没标注按 1 倍
function multiplierOf(name) {
  let m = name.match(/倍率\s*[:：]?\s*(\d+(?:\.\d+)?)/);
  if (!m) m = name.match(/(?:^|[\s|\-_/[(（])[x×]\s*(\d+(?:\.\d+)?)(?![\d.])/i);
  if (!m) m = name.match(/(\d+(?:\.\d+)?)\s*(?:x|倍)(?![a-z])/i);
  const v = m ? parseFloat(m[1]) : 1;
  return Number.isFinite(v) && v > 0 ? v : 1;
}

function smartGroup(name, members, extra) {
  return Object.assign({
    name, type: "smart", proxies: members, hidden: true,
    url: TEST_URL, interval: 600, tolerance: 50, lazy: true,
    timeout: 5000, "max-failed-times": 3, "expected-status": 204,
    "policy-priority": "专线|IPLC|IEPL|极速|稳定:1.5;试用:0.5"
  }, extra || {});
}

function selectGroup(name, members, icon, test) {
  const g = { name, type: "select", proxies: members, icon };
  if (test) { g.url = test; g.interval = 600; g.lazy = true; }
  return g;
}

function main(params) {
  if (!params || !Array.isArray(params.proxies) || params.proxies.length === 0) {
    throw new Error("H°21: 订阅里没有可用节点（需要平铺 proxies 格式）");
  }

  // 清理节点：屏蔽垃圾节点（信息行/广告/失效/无效占位/完全重复）、重名加序号、剔除不支持字段
  const dropFields = ["tun", "external-ui", "external-ui-url"];
  const seen = new Map();
  const seenExact = new Set();
  const nodes = [];
  for (const raw of params.proxies) {
    if (!raw || isJunkNode(raw)) continue;
    // 完全重复（同名+同类型+同服务器+同端口）只留一个；同服务器不同名是别名，保留
    const exactKey = [String(raw.name).trim(), String(raw.type).toLowerCase(),
      String(raw.server).toLowerCase(), Number(raw.port)].join("|");
    if (seenExact.has(exactKey)) continue;
    seenExact.add(exactKey);
    const node = Object.assign({}, raw);
    for (const f of dropFields) delete node[f];
    let name = String(node.name).trim();
    const count = (seen.get(name) || 0) + 1;
    seen.set(name, count);
    if (count > 1) name = `${name} #${count}`;
    node.name = name;
    nodes.push(node);
  }
  if (nodes.length === 0) throw new Error("H°21: 过滤后没有可用节点");

  // 按地区归组
  const byRegion = new Map();
  for (const node of nodes) {
    const r = regionOf(node.name);
    if (!byRegion.has(r)) byRegion.set(r, []);
    byRegion.get(r).push(node.name);
  }
  const regionNames = [...byRegion.keys()].sort((a, b) =>
    (a === OTHER_REGION) - (b === OTHER_REGION));

  // 特殊节点池：高倍率 / 家宽，没有就明确标（无），不拿别的组冒充
  const pool = (label, test) => {
    const hit = nodes.filter(n => test(n.name)).map(n => n.name);
    return hit.length
      ? smartGroup(label, hit)
      : smartGroup(`${label}（无）`, ["REJECT"]);
  };
  const premium = pool("高倍率节点", n => multiplierOf(n) > 1 || /高倍/.test(n));
  const residential = pool("家宽节点", n => /家宽|住宅|家庭宽带|residential|\bISP\b/i.test(n));

  const groups = [];
  // 地区组（隐藏，内部自动选最快）
  for (const r of regionNames) groups.push(smartGroup(r, byRegion.get(r)));
  groups.push(premium, residential);

  // 国内节点池：没有就明确标（无），不拿别的组冒充
  const cnNodes = byRegion.get(CN_REGION) || [];
  let cnPoolName = CN_REGION;
  if (cnNodes.length === 0) {
    cnPoolName = `${CN_REGION}（无）`;
    groups.push(smartGroup(cnPoolName, ["REJECT"]));
  }
  // 国内流量：默认直连（第一项），免流用户可切到国内地区组或某个具体国内节点
  const domesticMembers = ["DIRECT", cnPoolName,
    ...cnNodes.filter(n => n !== CN_REGION && n !== "DIRECT")];

  // 国家×倍率组合池：每个国家分低倍(<1)/1倍(含未标注)/高倍(>1)，
  // 只生成有节点的组合（如「🇭🇰 香港·低倍率」「🇭🇰 香港·高倍率」），空组合不显示不冒充
  const rateDefs = [
    ["低倍率", v => v < 1],
    ["1倍率", v => v === 1],
    ["高倍率", v => v > 1]
  ];
  const comboNames = [];
  for (const r of regionNames) {
    for (const [rateLabel, test] of rateDefs) {
      const hit = byRegion.get(r).filter(n => test(multiplierOf(n)));
      if (!hit.length) continue;
      const comboName = `${r}·${rateLabel}`;
      comboNames.push(comboName);
      groups.push(smartGroup(comboName, hit));
    }
  }

  const mainMembers = [...regionNames, "地区·倍率", premium.name, residential.name];
  const appMembers = ["主代理", ...regionNames];

  groups.push(selectGroup("主代理", mainMembers, ICONS.proxy, TEST_URL));
  groups.push(selectGroup("静态", nodes.map(n => n.name), ICONS.static, TEST_URL));
  groups.push(selectGroup("国内流量", domesticMembers, ICONS.cn, "https://www.baidu.com/"));
  // 可见合并组：只放国家×倍率组合池，只挂一个图标（内部自动最快）
  groups.push(selectGroup("地区·倍率", comboNames, ICONS.regionRate, TEST_URL));
  for (const app of APPS) groups.push(selectGroup(app.name, appMembers, app.icon, app.test));
  groups.push(selectGroup("兜底", appMembers, ICONS.final, TEST_URL));

  // 规则：局域网直连 → 广告拦截 → 应用分流 → 国内走「国内流量」组（默认直连）→ 其余走兜底
  const rules = [
    "RULE-SET,private-site,DIRECT",
    "RULE-SET,private-ip,DIRECT,no-resolve",
    "RULE-SET,ads,REJECT"
  ];
  for (const app of APPS) {
    for (const d of app.domains) rules.push(`DOMAIN-SUFFIX,${d},${app.name}`);
  }
  rules.push(
    "RULE-SET,telegram-site,社交",
    "RULE-SET,telegram-ip,社交,no-resolve",
    "RULE-SET,netflix-site,流媒体",
    "DOMAIN-SUFFIX,cn,国内流量",
    "RULE-SET,cn-site,国内流量",
    "RULE-SET,cn-ip,国内流量,no-resolve",
    "RULE-SET,noncn-site,主代理",
    "MATCH,兜底"
  );

  const out = Object.assign({}, params, {
    mode: "rule",
    "log-level": "info",
    ipv6: true,
    "unified-delay": true,
    "tcp-concurrent": true,
    "find-process-mode": "off",
    profile: { "store-selected": true, "store-fake-ip": true },
    proxies: nodes,
    "proxy-groups": groups,
    "rule-providers": {
      "private-site": ruleSet("geosite/private.mrs", "domain"),
      "private-ip": ruleSet("geoip/private.mrs", "ipcidr"),
      "ads": ruleSet("geosite/category-ads-all.mrs", "domain"),
      "telegram-site": ruleSet("geosite/telegram.mrs", "domain"),
      "telegram-ip": ruleSet("geoip/telegram.mrs", "ipcidr"),
      "netflix-site": ruleSet("geosite/netflix.mrs", "domain"),
      "cn-site": ruleSet("geosite/cn.mrs", "domain"),
      "cn-ip": ruleSet("geoip/cn.mrs", "ipcidr"),
      "noncn-site": ruleSet("geosite/geolocation-!cn.mrs", "domain")
    },
    rules,
    dns: {
      enable: true,
      ipv6: true,
      "enhanced-mode": "fake-ip",
      "fake-ip-range": "198.18.0.1/16",
      "fake-ip-filter": ["*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com"],
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
      "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "223.5.5.5"],
      "direct-nameserver": ["https://dns.alidns.com/dns-query"],
      fallback: ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"],
      "fallback-filter": { geoip: true, "geoip-code": "CN", geosite: ["gfw"] },
      "nameserver-policy": {
        "geosite:cn,private": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
        "geosite:category-ads-all": "rcode://success"
      }
    },
    sniffer: {
      enable: true,
      "force-dns-mapping": true,
      "parse-pure-ip": true,
      sniff: {
        TLS: { ports: [443, 8443] },
        HTTP: { ports: [80, "8080-8880"], "override-destination": true },
        QUIC: { ports: [443, 8443] }
      }
    }
  });
  // 客户端自行管理的字段不写进配置，避免冲突
  for (const f of ["tun", "external-ui", "external-ui-url", "external-controller",
                   "mixed-port", "port", "socks-port", "redir-port", "tproxy-port",
                   "allow-lan", "proxy-providers"]) delete out[f];
  return out;
}

if (typeof module !== "undefined") module.exports = main;
