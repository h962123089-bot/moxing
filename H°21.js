// H°21 — Concord 订阅覆写脚本（原创实现，2026-12-17 重写）
// 适配 FlClash 0.9.7：节点字段类型归一化（字符串型 port/udp/tls 等转回数字/布尔），顶层只保留脚本生成的键，避免新版逐个报告类型错误。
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
  regionRate: ICON_BASE + "/region-rate.svg",
  premium: ICON_BASE + "/premium.svg",
};

const TEST_URL = "https://www.gstatic.com/generate_204";

// 银行/支付：显式走「国内流量」（默认直连）且不用 fake-ip（真 IP），
// 避免 .com 银行域名掉进兜底代理、或 fake-ip 触发银行风控/网络异常
const FINANCE_DOMAINS = [
  "icbc.com.cn", "ccb.com", "abchina.com", "bankcomm.com", "boc.cn",
  "psbc.com", "cmbchina.com", "spdb.com.cn", "cib.com.cn", "cebbank.com",
  "cmbc.com.cn", "citicbank.com", "pingan.com", "hxb.com.cn", "cgbchina.com.cn",
  "bankofbeijing.com.cn", "bankofshanghai.com", "jsbchina.cn", "nbcb.com.cn",
  "hzbank.com.cn", "njcb.com.cn", "unionpay.com", "95516.com",
  "alipay.com", "tenpay.com", "mybank.cn", "webank.com"
];

// 地区识别表：[显示名, 匹配词...]，按顺序命中第一个
const REGIONS = [
  ["🇭🇰 香港", "香港", "Hong Kong", "HongKong", "HK", "HKG"],
  ["🇹🇼 台湾", "台湾", "台灣", "Taiwan", "TW", "TPE", "Taipei", "台北", "臺北", "高雄", "Kaohsiung"],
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
  ["🇯🇵 日本", "日本", "Japan", "JP", "Tokyo", "东京", "東京", "Osaka", "大阪", "Nagoya", "名古屋", "Fukuoka", "福冈", "Yokohama", "横滨"],
  ["🇰🇷 韩国", "韩国", "韓國", "南韩", "韩区", "한국", "South Korea", "Korea", "KR", "ICN", "SEL", "Seoul", "首尔", "首爾", "Busan", "釜山", "Incheon", "仁川", "韩"],
  ["🇸🇬 新加坡", "新加坡", "Singapore", "SG", "狮城"],
  ["🇺🇸 美国", "美国", "美國", "United States", "USA", "US", "America", "Los Angeles", "洛杉矶", "San Jose", "圣何塞", "Seattle", "西雅图", "New York", "纽约", "Chicago", "芝加哥", "Dallas", "达拉斯", "California", "加利福尼亚", "San Francisco", "旧金山", "SFO", "LAX", "Phoenix", "凤凰城", "Denver", "丹佛", "Atlanta", "亚特兰大", "Houston", "休斯顿", "Miami", "迈阿密", "Portland", "波特兰", "Las Vegas", "拉斯维加斯", "Ashburn", "Virginia", "弗吉尼亚", "Oregon", "俄勒冈", "Indiana", "Texas", "德克萨斯", "Boston", "波士顿", "Washington", "华盛顿", "Silicon Valley", "硅谷"],
  ["🇬🇧 英国", "英国", "英國", "United Kingdom", "UK", "GB", "London", "伦敦", "Manchester", "曼彻斯特", "Edinburgh", "爱丁堡"],
  ["🇩🇪 德国", "德国", "德國", "Germany", "DE", "Frankfurt", "法兰克福", "Munich", "慕尼黑", "Berlin", "柏林", "Hamburg", "汉堡"],
  ["🇫🇷 法国", "法国", "法國", "France", "FR", "Paris", "巴黎"],
  ["🇳🇱 荷兰", "荷兰", "荷蘭", "Netherlands", "NL", "Amsterdam", "阿姆斯特丹"],
  ["🇨🇦 加拿大", "加拿大", "Canada", "CA", "Toronto", "多伦多", "Vancouver", "温哥华", "Montreal", "蒙特利尔", "Calgary", "卡尔加里"],
  ["🇦🇺 澳大利亚", "澳大利亚", "澳洲", "Australia", "AU", "Sydney", "悉尼", "Melbourne", "墨尔本", "Brisbane", "布里斯班", "Perth", "珀斯", "Adelaide", "阿德莱德"],
  ["🇮🇳 印度", "印度", "India", "IN", "Mumbai", "孟买", "Delhi", "德里", "Bangalore", "班加罗尔", "Chennai", "金奈", "Hyderabad", "海得拉巴"],
  ["🇹🇭 泰国", "泰国", "泰國", "Thailand", "TH", "Bangkok", "曼谷"],
  ["🇻🇳 越南", "越南", "Vietnam", "VN", "Hanoi", "河内", "Ho Chi Minh", "胡志明"],
  ["🇲🇾 马来西亚", "马来西亚", "馬來西亞", "Malaysia", "MY", "Kuala Lumpur", "吉隆坡", "Penang", "槟城", "Johor", "新山"],
  ["🇮🇩 印度尼西亚", "印度尼西亚", "印尼", "Indonesia", "ID", "Jakarta", "雅加达", "Surabaya", "泗水", "Batam", "巴淡"],
  ["🇵🇭 菲律宾", "菲律宾", "菲律賓", "Philippines", "PH", "Manila", "马尼拉", "Cebu", "宿务"],
  ["🇹🇷 土耳其", "土耳其", "Turkey", "Türkiye", "TR", "Istanbul", "伊斯坦布尔"],
  ["🇷🇺 俄罗斯", "俄罗斯", "俄羅斯", "Russia", "RU", "Moscow", "莫斯科"],
  ["🇧🇷 巴西", "巴西", "Brazil", "BR", "Sao Paulo", "圣保罗", "Rio de Janeiro", "里约"],
  ["🇦🇪 阿联酋", "阿联酋", "阿聯酋", "UAE", "Dubai", "迪拜", "Abu Dhabi", "阿布扎比"],
  ["🇨🇭 瑞士", "瑞士", "Switzerland", "CH", "Zurich", "苏黎世", "Geneva", "日内瓦"],
  ["🇸🇪 瑞典", "瑞典", "Sweden", "SE", "Stockholm", "斯德哥尔摩", "Gothenburg", "哥德堡"],
  ["🇪🇸 西班牙", "西班牙", "Spain", "ES", "Madrid", "马德里", "Barcelona", "巴塞罗那"],
  ["🇮🇹 意大利", "意大利", "Italy", "IT", "Milan", "米兰", "Rome", "罗马"],
  ["🇵🇱 波兰", "波兰", "Poland", "PL", "Warsaw", "华沙"],
  ["🇫🇮 芬兰", "芬兰", "Finland", "FI", "Helsinki", "赫尔辛基"],
  ["🇳🇴 挪威", "挪威", "Norway", "Oslo", "奥斯陆"],
  ["🇩🇰 丹麦", "丹麦", "Denmark", "DK", "Copenhagen", "哥本哈根"],
  ["🇮🇪 爱尔兰", "爱尔兰", "Ireland", "IE", "Dublin", "都柏林"],
  ["🇧🇪 比利时", "比利时", "Belgium", "BE", "Brussels", "布鲁塞尔"],
  ["🇦🇹 奥地利", "奥地利", "Austria", "AT", "Vienna", "维也纳"],
  ["🇨🇿 捷克", "捷克", "Czech", "CZ", "Prague", "布拉格"],
  ["🇵🇹 葡萄牙", "葡萄牙", "Portugal", "PT", "Lisbon", "里斯本"],
  ["🇬🇷 希腊", "希腊", "Greece", "GR", "Athens", "雅典"],
  ["🇺🇦 乌克兰", "乌克兰", "Ukraine", "UA", "Kyiv", "Kiev", "基辅"],
  ["🇮🇱 以色列", "以色列", "Israel", "IL", "Tel Aviv", "特拉维夫"],
  ["🇿🇦 南非", "南非", "South Africa", "ZA", "Johannesburg", "约翰内斯堡"],
  ["🇲🇽 墨西哥", "墨西哥", "Mexico", "MX", "Mexico City", "墨西哥城"],
  ["🇦🇷 阿根廷", "阿根廷", "Argentina", "AR", "Buenos Aires", "布宜诺斯艾利斯"],
  ["🇨🇱 智利", "智利", "Chile", "CL", "Santiago", "圣地亚哥"],
  ["🇵🇪 秘鲁", "秘鲁", "Peru", "PE", "Lima", "利马"],
  ["🇨🇴 哥伦比亚", "哥伦比亚", "Colombia", "CO", "Bogota", "波哥大"],
  ["🇳🇿 新西兰", "新西兰", "New Zealand", "NZ", "Auckland", "奥克兰"],
  ["🇵🇰 巴基斯坦", "巴基斯坦", "Pakistan", "PK", "Karachi", "卡拉奇", "Lahore", "拉合尔"],
  ["🇧🇩 孟加拉", "孟加拉", "Bangladesh", "BD", "Dhaka", "达卡"],
  ["🇳🇵 尼泊尔", "尼泊尔", "Nepal", "NP", "Kathmandu", "加德满都"],
  ["🇱🇰 斯里兰卡", "斯里兰卡", "Sri Lanka", "LK", "Colombo", "科伦坡"],
  ["🇰🇭 柬埔寨", "柬埔寨", "Cambodia", "KH", "Phnom Penh", "金边"],
  ["🇲🇲 缅甸", "缅甸", "Myanmar", "MM", "Yangon", "仰光"],
  ["🇲🇳 蒙古", "蒙古国", "Mongolia", "MN", "Ulaanbaatar", "乌兰巴托"],
  ["🇰🇿 哈萨克斯坦", "哈萨克斯坦", "Kazakhstan", "KZ", "Almaty", "阿拉木图"],
  ["🇺🇿 乌兹别克斯坦", "乌兹别克斯坦", "Uzbekistan", "UZ", "Tashkent", "塔什干"],
  ["🇪🇬 埃及", "埃及", "Egypt", "EG", "Cairo", "开罗"],
  ["🇳🇬 尼日利亚", "尼日利亚", "Nigeria", "NG", "Lagos", "拉各斯"],
  ["🇰🇪 肯尼亚", "肯尼亚", "Kenya", "KE", "Nairobi", "内罗毕"],
  ["🇲🇦 摩洛哥", "摩洛哥", "Morocco", "MA", "Casablanca", "卡萨布兰卡"],
  ["🇮🇸 冰岛", "冰岛", "Iceland", "Reykjavik", "雷克雅未克"],
  ["🇱🇺 卢森堡", "卢森堡", "Luxembourg", "LU"],
  ["🇲🇹 马耳他", "马耳他", "Malta", "MT"],
  ["🇨🇾 塞浦路斯", "塞浦路斯", "Cyprus", "CY", "Nicosia", "尼科西亚"],
  ["🇪🇪 爱沙尼亚", "爱沙尼亚", "Estonia", "EE", "Tallinn", "塔林"],
  ["🇱🇻 拉脱维亚", "拉脱维亚", "Latvia", "LV", "Riga", "里加"],
  ["🇱🇹 立陶宛", "立陶宛", "Lithuania", "LT", "Vilnius", "维尔纽斯"],
  ["🇸🇰 斯洛伐克", "斯洛伐克", "Slovakia", "SK", "Bratislava", "布拉迪斯拉发"],
  ["🇭🇷 克罗地亚", "克罗地亚", "Croatia", "HR", "Zagreb", "萨格勒布"],
  ["🇷🇸 塞尔维亚", "塞尔维亚", "Serbia", "RS", "Belgrade", "贝尔格莱德"],
  ["🇧🇬 保加利亚", "保加利亚", "Bulgaria", "BG", "Sofia", "索非亚"],
  ["🇷🇴 罗马尼亚", "罗马尼亚", "Romania", "RO", "Bucharest", "布加勒斯特"],
  ["🇭🇺 匈牙利", "匈牙利", "Hungary", "HU", "Budapest", "布达佩斯"]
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
  /(到期|过期|過期)(时间|時間|日期|日)?\s*[:：]?\s*20\d\d/, /(到期|过期|過期)(时间|時間|日期|日)?\s*[:：]\s*\d/, /(套餐|订阅|訂閱|账号|帳號)(到期|过期|過期)/,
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
  /(tg|telegram|电报|電報|频道|頻道|群组|群組)\s*[:：]?\s*@[\w]{3,}/i, /^\s*@[\w]{3,}\s*$/,
  /^\s*流量\s*[:：]/, /^\s*[【\[][^】\]]*(节点|節點|专线|專線|线路|線路|地区|地區)[】\]]\s*$/,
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
    "x.ai", "grok.com", "perplexity.ai", "copilot.microsoft.com", "copilot.com", "huggingface.co",
    "poe.com", "character.ai", "midjourney.com", "runwayml.com", "elevenlabs.io", "cursor.com",
    "cursor.sh", "meta.ai", "mistral.ai", "cohere.com", "together.ai", "openrouter.ai",
    "groq.com", "replicate.com", "stability.ai", "suno.com", "you.com", "phind.com", "notebooklm.google.com"
  ]},
  { name: "流媒体", icon: ICONS.streaming, test: "https://www.netflix.com/", domains: [
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com", "youtube.com", "youtu.be",
    "youtube-nocookie.com", "youtubei.googleapis.com", "googlevideo.com", "ytimg.com", "yt.be",
    "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly", "byteoversea.com", "spotify.com",
    "scdn.co", "spotifycdn.com", "disneyplus.com", "bamgrid.com",
    "dssott.com", "max.com", "hbomax.com", "primevideo.com", "aiv-cdn.net", "tv.apple.com",
    "twitch.tv", "ttvnw.net", "hulu.com", "paramountplus.com", "peacocktv.com", "crunchyroll.com",
    "soundcloud.com", "vimeo.com", "dailymotion.com", "bilibili.tv", "music.apple.com",
    "discoveryplus.com", "pluto.tv", "tubitv.com", "viki.com", "iq.com", "wetv.vip", "viu.com", "funimation.com"
  ]},
  { name: "游戏", icon: ICONS.gaming, test: "https://store.steampowered.com/", domains: [
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "epicgames.com",
    "epicgames.dev", "unrealengine.com", "ea.com", "origin.com",
    "ubisoft.com", "battle.net", "blizzard.com", "xbox.com", "xboxlive.com", "playstation.com",
    "playstation.net", "nintendo.com", "nintendo.net", "gog.com", "riotgames.com", "leagueoflegends.com",
    "roblox.com", "rbxcdn.com", "minecraft.net", "minecraftservices.com", "mojang.com",
    "rockstargames.com", "hoyoverse.com", "riotcdn.net", "valorant.com", "activision.com",
    "callofduty.com", "supercell.com", "nianticlabs.com", "pokemon.com", "garena.com", "sega.com",
    "square-enix.com", "capcom.com", "bandainamcoent.com", "nintendo.co.jp"
  ]},
  { name: "社交", icon: ICONS.social, test: "https://api.telegram.org/", domains: [
    "telegram.org", "t.me", "telegram.me", "telesco.pe", "x.com", "twitter.com", "twimg.com", "discord.com",
    "discord.gg", "discord.media", "discordapp.com", "discordapp.net", "discordcdn.com",
    "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "fb.com", "messenger.com",
    "meta.com", "whatsapp.com", "whatsapp.net", "wa.me", "reddit.com", "redd.it", "redditmedia.com",
    "redditstatic.com", "snapchat.com", "snap.com", "sc-cdn.net", "pinterest.com", "pinimg.com",
    "threads.net", "threads.com", "linkedin.com", "licdn.com", "lnkd.in", "signal.org",
    "whispersystems.org", "line.me", "line-apps.com", "line-scdn.net", "medium.com", "quora.com",
    "substack.com", "tumblr.com", "bsky.app", "bsky.social", "mastodon.social"
  ]},
  { name: "开发", icon: ICONS.dev, test: "https://api.github.com/", domains: [
    "github.com", "githubusercontent.com", "githubassets.com", "github.io", "githubcopilot.com",
    "gitlab.com", "docker.com", "docker.io", "dockerusercontent.com", "npmjs.com", "npmjs.org",
    "yarnpkg.com", "pypi.org", "python.org", "kernel.org", "cloudflare.com", "workers.dev", "pages.dev",
    "google.com", "googleapis.com", "gstatic.com", "google.dev", "android.com", "stackoverflow.com",
    "jetbrains.com", "go.dev", "golang.org", "rust-lang.org", "apache.org", "maven.org", "gradle.org",
    "vercel.app", "vercel.com", "netlify.app", "netlify.com", "render.com", "railway.app",
    "supabase.co", "supabase.com", "visualstudio.com", "vscode.dev", "jsdelivr.net", "unpkg.com",
    "readthedocs.io", "gitbook.io", "hashicorp.com", "terraform.io", "kubernetes.io", "nodejs.org",
    "deno.land", "bun.sh", "brew.sh", "archlinux.org", "debian.org", "ubuntu.com", "mozilla.org"
  ]}
];

// 规则集（公开规则数据，.mrs 二进制格式，3 天更新一次，经主代理下载）
const RULE_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo";
function ruleSet(path, behavior) {
  return {
    type: "http", behavior, format: "mrs",
    url: `${RULE_BASE}/${path}`,
    path: `./ruleset/${path.replace("/", "-")}`,
    interval: 259200,
    proxy: "主代理"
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
  // 只有国旗表情、没有国家文字的节点名（如「🇰🇷 01 | 1x」）也要认
  for (const [label] of REGIONS) {
    const flag = label.split(" ")[0];
    if (flag && name.includes(flag)) return label;
  }
  for (const [label, ...words] of REGIONS) {
    for (const w of words) {
      if (/^[A-Z]{2,3}$/.test(w)) {
        // 地区代码要求独立出现，避免误伤普通单词；CN 后面不能跟数字，避免把 CN2 线路误判为国内
        const tail = w === "CN" ? "([^A-Za-z0-9]|$)" : "([^A-Za-z]|$)";
        if (new RegExp(`(^|[^A-Za-z])${w}${tail}`, "i").test(name)) return label;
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
  if (!m) m = name.match(/(?:^|[\s|\-_/[(（·])[x×](\d+(?:\.\d+)?)(?![\d.])/i);
  if (!m) m = name.match(/(?:^|[\s|\-_/[(（·\u4e00-\u9fff])(\d+(?:\.\d+)?)\s*(?:x|倍)(?![a-z])/i);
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


// 节点字段类型归一化：有些订阅把 port/udp/tls 写成字符串，0.9.7 起会逐个报告类型错误
const NODE_BOOL_FIELDS = ["udp", "tls", "skip-cert-verify", "tfo", "mptcp",
  "udp-over-tcp", "fast-open", "reuse", "insecure"];
const NODE_NUM_FIELDS = ["alterId", "routing-mark", "heartbeat-interval"];
function normalizeNode(node) {
  node.port = Number(node.port);
  if (node.server != null) node.server = String(node.server).trim();
  if (node.type != null) node.type = String(node.type).trim();
  for (const f of NODE_BOOL_FIELDS) {
    if (typeof node[f] === "string") {
      const v = node[f].trim().toLowerCase();
      if (v === "true") node[f] = true;
      else if (v === "false") node[f] = false;
    }
  }
  for (const f of NODE_NUM_FIELDS) {
    if (typeof node[f] === "string" && node[f].trim() !== "" && Number.isFinite(Number(node[f]))) {
      node[f] = Number(node[f]);
    }
  }
  return node;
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
    const node = normalizeNode(Object.assign({}, raw));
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
  // 高倍率：可见策略组（第一项自动选最快，也可手动选具体高倍节点），无节点标（无）
  const premiumNodes = nodes.filter(n => multiplierOf(n.name) > 1 || /高倍/.test(n.name)).map(n => n.name);
  const premiumName = premiumNodes.length ? "高倍率节点" : "高倍率节点（无）";
  const premiumAutoName = premiumNodes.length ? "高倍率自动" : "高倍率自动（无）";
  const premiumAuto = smartGroup(premiumAutoName, premiumNodes.length ? premiumNodes : ["REJECT"]);
  const residential = pool("家宽节点", n => /家宽|住宅|家庭宽带|residential|\bISP\b/i.test(n));

  const groups = [];
  // 地区组（隐藏，内部自动选最快）
  for (const r of regionNames) groups.push(smartGroup(r, byRegion.get(r)));
  groups.push(premiumAuto, residential);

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

  const mainMembers = [...regionNames, "地区·倍率", premiumName, residential.name];
  const appMembers = ["主代理", ...regionNames, "地区·倍率", premiumName, residential.name];

  groups.push(selectGroup("主代理", mainMembers, ICONS.proxy, TEST_URL));
  groups.push(selectGroup("静态", nodes.map(n => n.name), ICONS.static, TEST_URL));
  groups.push(selectGroup("国内流量", domesticMembers, ICONS.cn, "https://www.baidu.com/"));
  // 可见合并组：国家×倍率组合池，只挂一个图标（内部自动最快）；高倍率策略组也放进来方便找
  groups.push(selectGroup("地区·倍率", [premiumName, ...comboNames], ICONS.regionRate, TEST_URL));
  // 高倍率可见策略组：自动选最快或手动选具体节点
  groups.push(selectGroup(premiumName,
    premiumNodes.length ? [premiumAutoName, ...premiumNodes] : ["REJECT"],
    ICONS.premium, TEST_URL));
  for (const app of APPS) groups.push(selectGroup(app.name, appMembers, app.icon, app.test));
  groups.push(selectGroup("兜底", appMembers, ICONS.final, TEST_URL));

  // 规则：局域网直连 → 广告拦截 → 应用分流 → 国内走「国内流量」组（默认直连）→ 其余走兜底
  const rules = [
    "RULE-SET,private-site,DIRECT",
    "RULE-SET,private-ip,DIRECT,no-resolve",
    // 系统服务直连：苹果推送/门户检测走代理会延迟或误判无网，NTP 走 UDP 代理常失败
    "DOMAIN-SUFFIX,push.apple.com,DIRECT",
    "DOMAIN,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DST-PORT,123,DIRECT",
    ...FINANCE_DOMAINS.map(d => `DOMAIN-SUFFIX,${d},国内流量`),
    "RULE-SET,ads,REJECT"
  ];
  for (const app of APPS) {
    for (const d of app.domains) rules.push(`DOMAIN-SUFFIX,${d},${app.name}`);
  }
  rules.push(
    // 域名规则集补漏（应用域名表之外的同类服务），!cn 集不含国内服务
    "RULE-SET,ai-site,AI",
    "RULE-SET,social-site,社交",
    "RULE-SET,youtube-site,流媒体",
    "RULE-SET,telegram-site,社交",
    "RULE-SET,netflix-site,流媒体",
    // 直连 IP 流量（表情包/媒体/通话不走域名）：按 IP 段归组，不掉兜底
    "RULE-SET,telegram-ip,社交,no-resolve",
    "RULE-SET,facebook-ip,社交,no-resolve",
    "RULE-SET,twitter-ip,社交,no-resolve",
    "RULE-SET,netflix-ip,流媒体,no-resolve",
    "RULE-SET,google-ip,主代理,no-resolve",
    "DOMAIN-SUFFIX,cn,国内流量",
    "RULE-SET,cn-site,国内流量",
    "RULE-SET,cn-ip,国内流量,no-resolve",
    "RULE-SET,noncn-site,主代理",
    "MATCH,兜底"
  );

  // 顶层只保留脚本生成的键：订阅自带未知/类型错误字段不再透传（0.9.7 会逐个报告）
  const out = {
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
      "ai-site": ruleSet("geosite/category-ai-!cn.mrs", "domain"),
      "social-site": ruleSet("geosite/category-social-media-!cn.mrs", "domain"),
      "youtube-site": ruleSet("geosite/youtube.mrs", "domain"),
      "telegram-site": ruleSet("geosite/telegram.mrs", "domain"),
      "telegram-ip": ruleSet("geoip/telegram.mrs", "ipcidr"),
      "facebook-ip": ruleSet("geoip/facebook.mrs", "ipcidr"),
      "twitter-ip": ruleSet("geoip/twitter.mrs", "ipcidr"),
      "netflix-site": ruleSet("geosite/netflix.mrs", "domain"),
      "netflix-ip": ruleSet("geoip/netflix.mrs", "ipcidr"),
      "google-ip": ruleSet("geoip/google.mrs", "ipcidr"),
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
      "fake-ip-filter": ["*.lan", "*.local", "*.home.arpa", "+.in-addr.arpa", "+.ip6.arpa",
        "+.msftconnecttest.com", "+.msftncsi.com", "captive.apple.com", "+.ntp.org",
        "time.apple.com", "time.windows.com", "localhost.ptlogin2.qq.com",
        ...FINANCE_DOMAINS.map(d => "+." + d)],
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
      "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "223.5.5.5"],
      "direct-nameserver": ["https://dns.alidns.com/dns-query"],
      fallback: ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"],
      "fallback-filter": { geoip: true, "geoip-code": "CN" },
      "nameserver-policy": {
        "+.cn": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"]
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
  };
  return out;
}

if (typeof module !== "undefined") module.exports = main;
