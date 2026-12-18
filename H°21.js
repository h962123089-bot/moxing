// H°21 — Concord 订阅覆写脚本（原创实现，2026-12-17 重写）
// 适配 FlClash 0.9.7：节点字段类型归一化（字符串型 port/udp/tls 等转回数字/布尔），顶层只保留脚本生成的键，避免新版逐个报告类型错误。
// 设计（参考成熟脚本的服务分组粒度）：主代理/静态/国内流量 + 谷歌/AI/YouTube/Netflix/
// TikTok/Spotify/E-Hentai/Telegram/Meta/X/Discord/GitHub/Microsoft/Apple/Steam/
// PayPal/兜底（无流媒体/社交/开发/游戏总组，无专属组的服务跟主代理），
// 低倍率/高倍率/家宽有对应节点时才显示；手动选择优先，
// 主代理选地区；各服务组默认第一项是该服务适合的地区（订阅里有才用，没有才跟主代理），
// 地区池内部自动选最快、节点不通自动切换；手动改过的选择照样生效（可单独钉地区/节点）。
// 国内流量默认直连；订阅有国内节点时，可在「国内流量」组切到国内节点（免流用户用）。
// 垃圾节点屏蔽：信息行/过期/剩余流量/官网广告/无效占位/完全重复自动过滤，不误杀正常节点。
// 用法：在支持 JS 覆写的客户端中填入本脚本链接，刷新订阅即可。

// 组图标：外部 SVG 链接（统一 100 画布、图案占约 88% 加大一圈、无框、品牌色，
// 深浅界面都清晰；?v=2 防客户端图标缓存旧图）
const ICON_BASE = "https://raw.githubusercontent.com/h962123089-bot/moxing/main/icons";
const ICONS = {
  proxy: ICON_BASE + "/proxy.svg?v=2",
  static: ICON_BASE + "/static.svg?v=2",
  cn: ICON_BASE + "/cn.svg?v=2",
  ai: ICON_BASE + "/ai.svg?v=2",
  final: ICON_BASE + "/final.svg?v=2",
  google: ICON_BASE + "/google.svg?v=2",
  youtube: ICON_BASE + "/youtube.svg?v=2",
  netflix: ICON_BASE + "/netflix.svg?v=2",
  tiktok: ICON_BASE + "/tiktok.svg?v=2",
  spotify: ICON_BASE + "/spotify.svg?v=2",
  ehentai: ICON_BASE + "/ehentai.svg?v=2",
  telegram: ICON_BASE + "/telegram.svg?v=2",
  meta: ICON_BASE + "/meta.svg?v=2",
  x: ICON_BASE + "/x.svg?v=2",
  discord: ICON_BASE + "/discord.svg?v=2",
  github: ICON_BASE + "/github.svg?v=2",
  microsoft: ICON_BASE + "/microsoft.svg?v=2",
  apple: ICON_BASE + "/apple.svg?v=2",
  steam: ICON_BASE + "/steam.svg?v=2",
  paypal: ICON_BASE + "/paypal.svg?v=2",
  low: ICON_BASE + "/low.svg?v=2",
  premium: ICON_BASE + "/premium.svg?v=2",
  home: ICON_BASE + "/home.svg?v=2",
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

// 地区识别表：[显示名, 匹配词...]，覆盖全部国家/地区：国旗、中文/英文名、首都与主要城市、机场与地区代码
const REGIONS = [
  ["🇭🇰 香港", "Hong Kong", "HongKong", "HKG", "HK"],
  ["🇹🇼 台湾", "台灣", "Taiwan", "Taipei", "台北", "臺北", "TPE", "Kaohsiung", "高雄", "KHH", "Taichung", "台中", "臺中", "Tainan", "台南", "臺南", "TW"],
  ["🇲🇴 澳门", "澳門", "Macau", "Macao", "MFM", "MO"],
  ["🇨🇳 中国大陆", "国内", "回国", "大陆", "China Mainland", "Mainland China", "China", "CHN", "云南", "Yunnan", "内蒙古", "内蒙", "Inner Mongolia", "湖北", "Hubei", "湖南", "Hunan", "河北", "Hebei", "河南", "Henan", "山东", "Shandong", "山西", "Shanxi", "陕西", "Shaanxi", "安徽", "Anhui", "江西", "Jiangxi", "辽宁", "Liaoning", "吉林", "Jilin", "黑龙江", "Heilongjiang", "江苏", "Jiangsu", "浙江", "Zhejiang", "广东", "Guangdong", "广西", "Guangxi", "四川", "Sichuan", "贵州", "Guizhou", "海南", "Hainan", "甘肃", "Gansu", "青海", "Qinghai", "宁夏", "Ningxia", "新疆", "Xinjiang", "西藏", "Tibet", "福建", "Fujian", "北京", "Beijing", "PEK", "PKX", "上海", "Shanghai", "PVG", "SHA", "广州", "Guangzhou", "CAN", "深圳", "Shenzhen", "SZX", "成都", "Chengdu", "CTU", "TFU", "杭州", "Hangzhou", "HGH", "南京", "Nanjing", "NKG", "武汉", "Wuhan", "WUH", "西安", "Xi'an", "XIY", "重庆", "Chongqing", "CKG", "天津", "Tianjin", "TSN", "苏州", "Suzhou", "长沙", "Changsha", "CSX", "郑州", "Zhengzhou", "CGO", "青岛", "Qingdao", "TAO", "厦门", "Xiamen", "XMN", "昆明", "Kunming", "KMG", "大连", "Dalian", "DLC", "宁波", "Ningbo", "NGB", "合肥", "Hefei", "HFE", "福州", "Fuzhou", "FOC", "哈尔滨", "Harbin", "HRB", "济南", "Jinan", "TNA", "沈阳", "Shenyang", "SHE", "长春", "Changchun", "CGQ", "石家庄", "Shijiazhuang", "SJW", "太原", "Taiyuan", "TYN", "南昌", "Nanchang", "KHN", "贵阳", "Guiyang", "KWE", "南宁", "Nanning", "NNG", "兰州", "Lanzhou", "LHW", "海口", "Haikou", "HAK", "乌鲁木齐", "Urumqi", "URC", "呼和浩特", "Hohhot", "HET", "银川", "Yinchuan", "INC", "西宁", "Xining", "XNN", "拉萨", "Lhasa", "LXA", "东莞", "Dongguan", "佛山", "Foshan", "珠海", "Zhuhai", "ZUH", "中山", "Zhongshan", "惠州", "Huizhou", "CN"],
  ["🇯🇵 日本", "Japan", "JPN", "Tokyo", "东京", "東京", "NRT", "HND", "Osaka", "大阪", "KIX", "Nagoya", "名古屋", "NGO", "Fukuoka", "福冈", "FUK", "Yokohama", "横滨", "横浜", "Sapporo", "札幌", "CTS", "Sendai", "仙台", "SDJ", "Kyoto", "京都", "Kobe", "神户", "神戸", "Hiroshima", "广岛", "広島", "Okinawa", "冲绳", "沖縄", "OKA", "Kitakyushu", "千叶", "千葉", "Saitama", "埼玉", "Kawasaki", "川崎", "JP"],
  ["🇰🇷 韩国", "韓國", "南韩", "南韓", "韩区", "韓區", "한국", "South Korea", "Korea", "KOR", "Seoul", "首尔", "首爾", "ICN", "SEL", "Busan", "釜山", "PUS", "Incheon", "仁川", "Daegu", "大邱", "Daejeon", "大田", "Gwangju", "光州", "Ulsan", "蔚山", "Suwon", "水原", "Jeju", "济州", "濟州", "CJU", "韩", "韓", "KR"],
  ["🇰🇵 朝鲜", "朝鮮", "北韩", "北韓", "North Korea", "DPRK", "PRK", "Pyongyang", "平壤", "平壤市", "FNJ", "KP"],
  ["🇲🇳 蒙古", "蒙古国", "蒙古國", "Mongolia", "MNG", "Ulaanbaatar", "乌兰巴托", "烏蘭巴托", "UBN", "ULN", "MN"],
  ["🇸🇬 新加坡", "Singapore", "SGP", "狮城", "獅城", "SIN", "SG"],
  ["🇹🇭 泰国", "泰國", "Thailand", "THA", "Bangkok", "曼谷", "BKK", "DMK", "Chiang Mai", "清迈", "清邁", "CNX", "Phuket", "普吉", "HKT", "Pattaya", "芭提雅", "TH"],
  ["🇻🇳 越南", "Vietnam", "Viet Nam", "VNM", "Hanoi", "河内", "河內", "HAN", "Ho Chi Minh", "胡志明", "Saigon", "西贡", "西貢", "SGN", "Da Nang", "岘港", "峴港", "DAD", "Haiphong", "海防", "Can Tho", "芹苴", "VN"],
  ["🇲🇾 马来西亚", "馬來西亞", "大马", "大馬", "Malaysia", "MYS", "Kuala Lumpur", "吉隆坡", "KUL", "Penang", "槟城", "檳城", "PEN", "Johor Bahru", "新山", "JHB", "Kota Kinabalu", "亚庇", "亞庇", "BKI", "Kuching", "古晋", "古晉", "KCH", "Malacca", "马六甲", "馬六甲", "Ipoh", "怡保", "MY"],
  ["🇮🇩 印度尼西亚", "印度尼西亞", "印尼", "Indonesia", "IDN", "Jakarta", "雅加达", "雅加達", "CGK", "Surabaya", "泗水", "SUB", "Batam", "巴淡", "BTH", "Bali", "巴厘", "Denpasar", "登巴萨", "登巴薩", "DPS", "Bandung", "万隆", "萬隆", "Medan", "棉兰", "棉蘭", "KNO", "Makassar", "望加锡", "望加錫", "UPG", "Semarang", "三宝垄", "三寶壟", "Palembang", "巨港", "ID"],
  ["🇵🇭 菲律宾", "菲律賓", "Philippines", "Manila", "马尼拉", "馬尼拉", "MNL", "Cebu", "宿务", "宿務", "CEB", "Davao", "达沃", "達沃", "DVO", "Clark", "克拉克", "CRK", "Iloilo", "伊洛伊洛", "Baguio", "碧瑶", "碧瑤", "PH"],
  ["🇲🇲 缅甸", "緬甸", "Myanmar", "Burma", "MMR", "Yangon", "仰光", "RGN", "Mandalay", "曼德勒", "MDL", "Naypyidaw", "内比都", "內比都", "MM"],
  ["🇰🇭 柬埔寨", "Cambodia", "KHM", "Phnom Penh", "金边", "金邊", "PNH", "Siem Reap", "暹粒", "SAI", "REP", "Sihanoukville", "西哈努克", "KOS", "KH"],
  ["🇱🇦 老挝", "老撾", "寮国", "寮國", "Laos", "Lao PDR", "LAO", "Vientiane", "万象", "萬象", "VTE", "Luang Prabang", "琅勃拉邦", "LPQ", "LA"],
  ["🇧🇳 文莱", "汶莱", "汶萊", "Brunei", "BRN", "Bandar Seri Begawan", "斯里巴加湾", "斯里巴加灣", "BWN", "BN"],
  ["🇹🇱 东帝汶", "東帝汶", "Timor-Leste", "East Timor", "Dili", "帝力", "DIL", "TL"],
  ["🇮🇳 印度", "India", "IND", "Mumbai", "孟买", "孟買", "BOM", "Delhi", "德里", "New Delhi", "新德里", "DEL", "Bangalore", "Bengaluru", "班加罗尔", "班加羅爾", "Chennai", "金奈", "MAA", "Hyderabad", "海得拉巴", "HYD", "Kolkata", "加尔各答", "加爾各答", "CCU", "Pune", "浦那", "Ahmedabad", "艾哈迈达巴德", "艾哈邁達巴德", "AMD", "Kochi", "科钦", "科欽", "Goa", "果阿", "Jaipur", "斋浦尔", "齋浦爾", "IN"],
  ["🇵🇰 巴基斯坦", "Pakistan", "PAK", "Karachi", "卡拉奇", "KHI", "Lahore", "拉合尔", "拉合爾", "LHE", "Islamabad", "伊斯兰堡", "伊斯蘭堡", "ISB", "Rawalpindi", "拉瓦尔品第", "拉瓦爾品第", "Faisalabad", "费萨拉巴德", "費薩拉巴德", "PK"],
  ["🇧🇩 孟加拉", "孟加拉国", "孟加拉國", "Bangladesh", "BGD", "Dhaka", "达卡", "達卡", "DAC", "Chittagong", "Chattogram", "吉大港", "CGP", "Khulna", "库尔纳", "庫爾納", "Sylhet", "锡尔赫特", "錫爾赫特", "BD"],
  ["🇳🇵 尼泊尔", "尼泊爾", "Nepal", "NPL", "Kathmandu", "加德满都", "加德滿都", "KTM", "Pokhara", "博卡拉", "NP"],
  ["🇱🇰 斯里兰卡", "斯里蘭卡", "Sri Lanka", "LKA", "Colombo", "科伦坡", "科倫坡", "CMB", "LK"],
  ["🇧🇹 不丹", "不丹王国", "Bhutan", "BTN", "Thimphu", "廷布", "Paro", "帕罗", "帕羅", "PBH", "BT"],
  ["🇲🇻 马尔代夫", "馬爾代夫", "马尔地夫", "馬爾地夫", "Maldives", "MDV", "Male", "马累", "馬累", "MLE", "MV"],
  ["🇦🇫 阿富汗", "Afghanistan", "AFG", "Kabul", "喀布尔", "喀布爾", "KBL", "Herat", "赫拉特", "Kandahar", "坎大哈", "AF"],
  ["🇰🇿 哈萨克斯坦", "哈薩克斯坦", "Kazakhstan", "KAZ", "Almaty", "阿拉木图", "阿拉木圖", "ALA", "Astana", "阿斯塔纳", "阿斯塔納", "NQZ", "TSE", "Shymkent", "奇姆肯特", "KZ"],
  ["🇺🇿 乌兹别克斯坦", "烏茲別克斯坦", "Uzbekistan", "UZB", "Tashkent", "塔什干", "TAS", "Samarkand", "撒马尔罕", "撒馬爾罕", "SKD", "Bukhara", "布哈拉", "UZ"],
  ["🇹🇲 土库曼斯坦", "土庫曼斯坦", "Turkmenistan", "TKM", "Ashgabat", "阿什哈巴德", "ASB", "TM"],
  ["🇹🇯 塔吉克斯坦", "Tajikistan", "TJK", "Dushanbe", "杜尚别", "杜尚別", "DYU", "TJ"],
  ["🇰🇬 吉尔吉斯斯坦", "吉爾吉斯斯坦", "吉尔吉斯", "吉爾吉斯", "Kyrgyzstan", "KGZ", "Bishkek", "比什凯克", "比什凱克", "FRU", "KG"],
  ["🇦🇿 阿塞拜疆", "Azerbaijan", "AZE", "Baku", "巴库", "巴庫", "GYD", "AZ"],
  ["🇬🇪 格鲁吉亚", "格魯吉亞", "Georgia", "GEO", "Tbilisi", "第比利斯", "TBS", "Batumi", "巴统", "巴統", "BUS", "GE"],
  ["🇦🇲 亚美尼亚", "亞美尼亞", "Armenia", "ARM", "Yerevan", "埃里温", "埃里溫", "EVN", "AM"],
  ["🇮🇷 伊朗", "Iran", "Persia", "IRN", "Tehran", "德黑兰", "德黑蘭", "IKA", "THR", "Mashhad", "马什哈德", "馬什哈德", "Isfahan", "伊斯法罕", "Shiraz", "设拉子", "設拉子", "Tabriz", "大不里士", "IR"],
  ["🇮🇶 伊拉克", "Iraq", "IRQ", "Baghdad", "巴格达", "巴格達", "BGW", "Basra", "巴士拉", "Erbil", "埃尔比勒", "埃爾比勒", "EBL", "Mosul", "摩苏尔", "摩蘇爾", "IQ"],
  ["🇸🇦 沙特阿拉伯", "沙特", "沙烏地阿拉伯", "Saudi Arabia", "SAU", "Riyadh", "利雅得", "RUH", "Jeddah", "吉达", "吉達", "JED", "Dammam", "达曼", "達曼", "DMM", "Mecca", "麦加", "麥加", "Medina", "麦地那", "麥地那", "SA"],
  ["🇦🇪 阿联酋", "阿聯酋", "阿拉伯联合酋长国", "阿拉伯聯合酋長國", "UAE", "United Arab Emirates", "ARE", "Dubai", "迪拜", "DXB", "Abu Dhabi", "阿布扎比", "AUH", "Sharjah", "沙迦", "SHJ", "Ajman", "阿治曼", "AE"],
  ["🇶🇦 卡塔尔", "卡塔爾", "Qatar", "QAT", "Doha", "多哈", "DOH", "QA"],
  ["🇰🇼 科威特", "Kuwait", "KWT", "Kuwait City", "科威特城", "KWI", "KW"],
  ["🇴🇲 阿曼", "Oman", "OMN", "Muscat", "马斯喀特", "馬斯喀特", "MCT", "Salalah", "塞拉莱", "塞拉萊", "OM"],
  ["🇧🇭 巴林", "Bahrain", "BHR", "Manama", "麦纳麦", "麥納麥", "BAH", "BH"],
  ["🇾🇪 也门", "也門", "Yemen", "YEM", "Sanaa", "萨那", "薩那", "SAH", "Aden", "亚丁", "亞丁", "YE"],
  ["🇯🇴 约旦", "約旦", "Jordan", "JOR", "Amman", "安曼", "AMM", "Aqaba", "亚喀巴", "亞喀巴", "JO"],
  ["🇱🇧 黎巴嫩", "Lebanon", "LBN", "Beirut", "贝鲁特", "貝魯特", "BEY", "LB"],
  ["🇸🇾 叙利亚", "敘利亞", "Syria", "SYR", "Damascus", "大马士革", "大馬士革", "DAM", "Aleppo", "阿勒颇", "阿勒頗", "SY"],
  ["🇮🇱 以色列", "Israel", "ISR", "Tel Aviv", "特拉维夫", "特拉維夫", "TLV", "Jerusalem", "耶路撒冷", "Haifa", "海法", "IL"],
  ["🇵🇸 巴勒斯坦", "Palestine", "PSE", "Ramallah", "拉姆安拉", "Gaza", "加沙", "加薩", "PS"],
  ["🇹🇷 土耳其", "Turkey", "Türkiye", "Turkiye", "TUR", "Istanbul", "伊斯坦布尔", "伊斯坦布爾", "IST", "SAW", "Ankara", "安卡拉", "ESB", "Izmir", "伊兹密尔", "伊茲密爾", "ADB", "Antalya", "安塔利亚", "安塔利亞", "AYT", "TR"],
  ["🇨🇾 塞浦路斯", "Cyprus", "CYP", "Nicosia", "尼科西亚", "尼科西亞", "Larnaca", "拉纳卡", "拉納卡", "LCA", "Limassol", "利马索尔", "利馬索爾", "CY"],
  ["🇬🇧 英国", "英國", "United Kingdom", "UK", "GBR", "Great Britain", "England", "英格兰", "英格蘭", "Scotland", "苏格兰", "蘇格蘭", "Wales", "威尔士", "威爾士", "Northern Ireland", "北爱尔兰", "北愛爾蘭", "London", "伦敦", "倫敦", "LHR", "LGW", "STN", "Manchester", "曼彻斯特", "曼徹斯特", "MAN", "Edinburgh", "爱丁堡", "愛丁堡", "EDI", "Glasgow", "格拉斯哥", "GLA", "Birmingham", "伯明翰", "BHX", "Bristol", "布里斯托", "BRS", "Leeds", "利兹", "利茲", "Liverpool", "利物浦", "Sheffield", "谢菲尔德", "謝菲爾德", "Newcastle", "纽卡斯尔", "紐卡斯爾", "Belfast", "贝尔法斯特", "貝爾法斯特", "Cardiff", "卡迪夫", "GB"],
  ["🇮🇪 爱尔兰", "愛爾蘭", "Ireland", "IRL", "Dublin", "都柏林", "DUB", "Cork", "科克", "Galway", "戈尔韦", "戈爾韋", "Shannon", "香农", "香農", "SNN", "IE"],
  ["🇫🇷 法国", "法國", "France", "Paris", "巴黎", "CDG", "ORY", "Lyon", "里昂", "LYS", "Marseille", "马赛", "馬賽", "MRS", "Nice", "尼斯", "NCE", "Toulouse", "图卢兹", "圖盧茲", "TLS", "Bordeaux", "波尔多", "波爾多", "BOD", "Nantes", "南特", "NTE", "Lille", "里尔", "里爾", "Strasbourg", "斯特拉斯堡", "FR"],
  ["🇩🇪 德国", "德國", "Germany", "DEU", "Frankfurt", "法兰克福", "法蘭克福", "FRA", "Munich", "慕尼黑", "MUC", "Berlin", "柏林", "BER", "Hamburg", "汉堡", "漢堡", "HAM", "Cologne", "科隆", "CGN", "Stuttgart", "斯图加特", "斯圖加特", "STR", "Dusseldorf", "Düsseldorf", "杜塞尔多夫", "杜塞爾多夫", "DUS", "Leipzig", "莱比锡", "萊比錫", "Dresden", "德累斯顿", "德累斯頓", "Nuremberg", "纽伦堡", "紐倫堡", "Hannover", "汉诺威", "漢諾威", "DE"],
  ["🇳🇱 荷兰", "荷蘭", "Netherlands", "Holland", "NLD", "Amsterdam", "阿姆斯特丹", "AMS", "Rotterdam", "鹿特丹", "RTM", "Eindhoven", "埃因霍温", "埃因霍溫", "EIN", "Utrecht", "乌得勒支", "烏得勒支", "The Hague", "海牙", "NL"],
  ["🇧🇪 比利时", "比利時", "Belgium", "BEL", "Brussels", "布鲁塞尔", "布魯塞爾", "BRU", "Antwerp", "安特卫普", "安特衛普", "Ghent", "根特", "Bruges", "布鲁日", "布魯日", "BE"],
  ["🇱🇺 卢森堡", "盧森堡", "Luxembourg", "LUX", "Luxembourg City", "卢森堡市", "盧森堡市", "LU"],
  ["🇨🇭 瑞士", "Switzerland", "CHE", "Zurich", "苏黎世", "蘇黎世", "ZRH", "Geneva", "日内瓦", "日內瓦", "GVA", "Basel", "巴塞尔", "巴塞爾", "BSL", "Bern", "伯尔尼", "伯爾尼", "Lausanne", "洛桑", "CH"],
  ["🇦🇹 奥地利", "奧地利", "Austria", "AUT", "Vienna", "维也纳", "維也納", "VIE", "Salzburg", "萨尔茨堡", "薩爾茨堡", "SZG", "Innsbruck", "因斯布鲁克", "因斯布魯克", "Graz", "格拉茨", "Linz", "林茨", "AT"],
  ["🇮🇹 意大利", "Italy", "ITA", "Milan", "米兰", "米蘭", "MXP", "LIN", "Rome", "罗马", "羅馬", "FCO", "CIA", "Venice", "威尼斯", "VCE", "Naples", "那不勒斯", "NAP", "Turin", "都灵", "都靈", "TRN", "Bologna", "博洛尼亚", "博洛尼亞", "BLQ", "Florence", "佛罗伦萨", "佛羅倫薩", "FLR", "Palermo", "巴勒莫", "Genoa", "热那亚", "熱那亞", "IT"],
  ["🇪🇸 西班牙", "Spain", "ESP", "Madrid", "马德里", "馬德里", "MAD", "Barcelona", "巴塞罗那", "BCN", "Valencia", "瓦伦西亚", "瓦倫西亞", "VLC", "Seville", "塞维利亚", "塞維利亞", "SVQ", "Malaga", "Málaga", "马拉加", "馬拉加", "AGP", "Bilbao", "毕尔巴鄂", "畢爾巴鄂", "BIO", "Palma", "帕尔马", "帕爾馬", "PMI", "Alicante", "阿利坎特", "ALC", "Granada", "格拉纳达", "格拉納達", "ES"],
  ["🇵🇹 葡萄牙", "Portugal", "PRT", "Lisbon", "里斯本", "LIS", "Porto", "波尔图", "波爾圖", "OPO", "Faro", "法鲁", "法魯", "FAO", "Madeira", "马德拉", "馬德拉", "Funchal", "丰沙尔", "豐沙爾", "Azores", "亚速尔", "亞速爾", "PT"],
  ["🇦🇩 安道尔", "安道爾", "Andorra", "AND", "Andorra la Vella", "安道尔城", "安道爾城", "AD"],
  ["🇲🇨 摩纳哥", "Monaco", "Monte Carlo", "蒙特卡洛", "MC"],
  ["🇸🇲 圣马力诺", "聖馬力諾", "San Marino", "SMR", "SM"],
  ["🇻🇦 梵蒂冈", "梵蒂岡", "Vatican", "VAT", "Holy See", "教廷", "VA"],
  ["🇲🇹 马耳他", "馬耳他", "Malta", "MLT", "Valletta", "瓦莱塔", "瓦萊塔", "MLA", "MT"],
  ["🇬🇷 希腊", "希臘", "Greece", "GRC", "Athens", "雅典", "ATH", "Thessaloniki", "塞萨洛尼基", "塞薩洛尼基", "SKG", "Crete", "克里特", "Heraklion", "伊拉克利翁", "Rhodes", "罗得", "羅得", "Santorini", "圣托里尼", "聖托里尼", "GR"],
  ["🇦🇱 阿尔巴尼亚", "阿爾巴尼亞", "Albania", "ALB", "Tirana", "地拉那", "TIA", "AL"],
  ["🇲🇰 北马其顿", "北馬其頓", "马其顿", "馬其頓", "North Macedonia", "Macedonia", "MKD", "Skopje", "斯科普里", "SKP", "MK"],
  ["🇲🇪 黑山", "Montenegro", "MNE", "Podgorica", "波德戈里察", "TGD", "Budva", "布德瓦", "ME"],
  ["🇧🇦 波黑", "波斯尼亚和黑塞哥维那", "波士尼亞與赫塞哥維納", "Bosnia", "Bosnia and Herzegovina", "BIH", "Sarajevo", "萨拉热窝", "薩拉熱窩", "SJJ", "Mostar", "莫斯塔尔", "莫斯塔爾", "BA"],
  ["🇷🇸 塞尔维亚", "塞爾維亞", "Serbia", "SRB", "Belgrade", "贝尔格莱德", "貝爾格萊德", "BEG", "Novi Sad", "诺维萨德", "諾維薩德", "RS"],
  ["🇭🇷 克罗地亚", "克羅地亞", "Croatia", "HRV", "Zagreb", "萨格勒布", "薩格勒布", "ZAG", "Split", "斯普利特", "SPU", "Dubrovnik", "杜布罗夫尼克", "杜布羅夫尼克", "DBV", "Rijeka", "里耶卡", "HR"],
  ["🇸🇮 斯洛文尼亚", "斯洛文尼亞", "Slovenia", "SVN", "Ljubljana", "卢布尔雅那", "盧布爾雅那", "LJU", "Maribor", "马里博尔", "馬里博爾", "SI"],
  ["🇸🇰 斯洛伐克", "Slovakia", "SVK", "Bratislava", "布拉迪斯拉发", "布拉迪斯拉發", "BTS", "Kosice", "Košice", "科希策", "KSC", "SK"],
  ["🇨🇿 捷克", "Czechia", "Czech Republic", "CZE", "Prague", "布拉格", "PRG", "Brno", "布尔诺", "布爾諾", "BRQ", "Ostrava", "俄斯特拉发", "俄斯特拉發", "CZ"],
  ["🇵🇱 波兰", "波蘭", "Poland", "POL", "Warsaw", "华沙", "華沙", "WAW", "Krakow", "Kraków", "克拉科夫", "KRK", "Gdansk", "Gdańsk", "格但斯克", "GDN", "Wroclaw", "Wrocław", "弗罗茨瓦夫", "弗羅茨瓦夫", "WRO", "Poznan", "Poznań", "波兹南", "POZ", "Katowice", "卡托维兹", "卡托維茲", "KTW", "Lodz", "Łódź", "罗兹", "羅茲", "PL"],
  ["🇭🇺 匈牙利", "Hungary", "HUN", "Budapest", "布达佩斯", "布達佩斯", "BUD", "Debrecen", "德布勒森", "DEB", "HU"],
  ["🇷🇴 罗马尼亚", "羅馬尼亞", "Romania", "ROU", "Bucharest", "布加勒斯特", "OTP", "Cluj", "克卢日", "克盧日", "CLJ", "Timisoara", "Timișoara", "蒂米什瓦拉", "TSR", "Iasi", "Iași", "雅西", "RO"],
  ["🇧🇬 保加利亚", "保加利亞", "Bulgaria", "BGR", "Sofia", "索非亚", "索菲亞", "SOF", "Varna", "瓦尔纳", "瓦爾納", "VAR", "Burgas", "布尔加斯", "布爾加斯", "BOJ", "Plovdiv", "普罗夫迪夫", "普羅夫迪夫", "BG"],
  ["🇲🇩 摩尔多瓦", "摩爾多瓦", "Moldova", "MDA", "Chisinau", "Chișinău", "基希讷乌", "基希訥烏", "KIV", "RMO", "MD"],
  ["🇺🇦 乌克兰", "烏克蘭", "Ukraine", "UKR", "Kyiv", "Kiev", "基辅", "基輔", "KBP", "IEV", "Lviv", "利沃夫", "LWO", "Odesa", "Odessa", "敖德萨", "敖德薩", "ODS", "Kharkiv", "哈尔科夫", "哈爾科夫", "Dnipro", "第聂伯", "第聶伯", "UA"],
  ["🇧🇾 白俄罗斯", "白俄羅斯", "Belarus", "BLR", "Minsk", "明斯克", "MSQ", "Grodno", "格罗德诺", "格羅德諾", "Brest", "布列斯特", "Vitebsk", "维捷布斯克", "維捷布斯克", "BY"],
  ["🇷🇺 俄罗斯", "俄羅斯", "Russia", "Russian Federation", "RUS", "Moscow", "莫斯科", "SVO", "DME", "VKO", "Saint Petersburg", "St Petersburg", "圣彼得堡", "聖彼得堡", "LED", "Novosibirsk", "新西伯利亚", "新西伯利亞", "OVB", "Yekaterinburg", "叶卡捷琳堡", "葉卡捷琳堡", "SVX", "Kazan", "喀山", "KZN", "Sochi", "索契", "AER", "Vladivostok", "符拉迪沃斯托克", "海参崴", "海參崴", "VVO", "Krasnodar", "克拉斯诺达尔", "克拉斯諾達爾", "Samara", "萨马拉", "薩馬拉", "Ufa", "乌法", "烏法", "Rostov", "罗斯托夫", "羅斯托夫", "Kaliningrad", "加里宁格勒", "加里寧格勒", "KGD", "RU"],
  ["🇱🇹 立陶宛", "Lithuania", "LTU", "Vilnius", "维尔纽斯", "維爾紐斯", "VNO", "Kaunas", "考纳斯", "考納斯", "KUN", "Klaipeda", "Klaipėda", "克莱佩达", "克萊佩達", "LT"],
  ["🇱🇻 拉脱维亚", "拉脫維亞", "Latvia", "LVA", "Riga", "里加", "RIX", "Daugavpils", "陶格夫匹尔斯", "陶格夫匹爾斯", "LV"],
  ["🇪🇪 爱沙尼亚", "愛沙尼亞", "Estonia", "EST", "Tallinn", "塔林", "TLL", "Tartu", "塔尔图", "塔爾圖", "EE"],
  ["🇫🇮 芬兰", "芬蘭", "Finland", "FIN", "Helsinki", "赫尔辛基", "赫爾辛基", "HEL", "Tampere", "坦佩雷", "TMP", "Turku", "图尔库", "圖爾庫", "Oulu", "奥卢", "奧盧", "Rovaniemi", "罗瓦涅米", "羅瓦涅米", "FI"],
  ["🇸🇪 瑞典", "Sweden", "SWE", "Stockholm", "斯德哥尔摩", "斯德哥爾摩", "ARN", "BMA", "Gothenburg", "哥德堡", "GOT", "Malmo", "Malmö", "马尔默", "馬爾默", "MMX", "Uppsala", "乌普萨拉", "烏普薩拉", "SE"],
  ["🇳🇴 挪威", "Norway", "NOR", "Oslo", "奥斯陆", "奧斯陸", "OSL", "Bergen", "卑尔根", "卑爾根", "BGO", "Trondheim", "特隆赫姆", "TRD", "Stavanger", "斯塔万格", "斯塔萬格", "SVG", "Tromso", "Tromsø", "特罗姆瑟", "特羅姆瑟", "TOS", "NO"],
  ["🇩🇰 丹麦", "丹麥", "Denmark", "DNK", "Copenhagen", "哥本哈根", "CPH", "Aarhus", "奥胡斯", "奧胡斯", "AAR", "Aalborg", "奥尔堡", "奧爾堡", "AAL", "Odense", "欧登塞", "歐登塞", "DK"],
  ["🇮🇸 冰岛", "冰島", "Iceland", "ISL", "Reykjavik", "Reykjavík", "雷克雅未克", "KEF", "RKV", "Akureyri", "阿克雷里", "IS"],
  ["🇫🇴 法罗群岛", "法羅群島", "Faroe Islands", "FRO", "Torshavn", "Tórshavn", "托尔斯港", "托爾斯港", "FAE", "FO"],
  ["🇬🇮 直布罗陀", "直布羅陀", "Gibraltar", "GIB", "GI"],
  ["🇮🇲 马恩岛", "馬恩島", "Isle of Man", "IMN", "Douglas", "道格拉斯", "IOM", "IM"],
  ["🇯🇪 泽西", "澤西", "Jersey", "JEY", "Saint Helier", "圣赫利尔", "聖赫利爾", "JER", "JE"],
  ["🇬🇬 根西", "Guernsey", "GGY", "Saint Peter Port", "圣彼得港", "聖彼得港", "GCI", "GG"],
  ["🇦🇽 奥兰", "奧蘭", "Åland", "Aland Islands", "Mariehamn", "玛丽港", "瑪麗港", "MHQ", "AX"],
  ["🇱🇮 列支敦士登", "Liechtenstein", "LIE", "Vaduz", "瓦杜兹", "瓦杜茲", "LI"],
  ["🇽🇰 科索沃", "Kosovo", "XKX", "Pristina", "普里什蒂纳", "普里什蒂納", "PRN", "XK"],
  ["🇸🇯 斯瓦尔巴", "斯瓦爾巴", "Svalbard", "SJM", "Longyearbyen", "朗伊尔城", "朗伊爾城", "LYR", "SJ"],
  ["🇺🇸 美国", "美國", "United States", "USA", "America", "Los Angeles", "洛杉矶", "洛杉磯", "LAX", "San Jose", "圣何塞", "聖何塞", "SJC", "Seattle", "西雅图", "西雅圖", "SEA", "New York", "纽约", "紐約", "JFK", "EWR", "LGA", "Chicago", "芝加哥", "ORD", "MDW", "Dallas", "达拉斯", "達拉斯", "DFW", "DAL", "California", "加利福尼亚", "加利福尼亞", "San Francisco", "旧金山", "舊金山", "SFO", "Phoenix", "凤凰城", "鳳凰城", "PHX", "Denver", "丹佛", "DEN", "Atlanta", "亚特兰大", "亞特蘭大", "ATL", "Houston", "休斯顿", "休斯頓", "IAH", "HOU", "Miami", "迈阿密", "邁阿密", "MIA", "Portland", "波特兰", "波特蘭", "PDX", "Las Vegas", "拉斯维加斯", "拉斯維加斯", "LAS", "Ashburn", "Virginia", "弗吉尼亚", "弗吉尼亞", "IAD", "DCA", "Oregon", "俄勒冈", "俄勒岡", "Indiana", "印第安纳", "印第安納", "Texas", "德克萨斯", "德克薩斯", "Boston", "波士顿", "波士頓", "BOS", "Washington", "华盛顿", "華盛頓", "Silicon Valley", "硅谷", "矽谷", "San Diego", "圣地亚哥", "聖地牙哥", "SAN", "Sacramento", "萨克拉门托", "薩克拉門托", "SMF", "Salt Lake City", "盐湖城", "鹽湖城", "SLC", "Austin", "奥斯汀", "奧斯汀", "AUS", "Minneapolis", "明尼阿波利斯", "MSP", "Detroit", "底特律", "DTW", "Philadelphia", "费城", "費城", "PHL", "Charlotte", "夏洛特", "CLT", "Orlando", "奥兰多", "奧蘭多", "MCO", "Tampa", "坦帕", "TPA", "Nashville", "纳什维尔", "納什維爾", "BNA", "Kansas City", "堪萨斯城", "堪薩斯城", "MCI", "Columbus", "哥伦布", "哥倫布", "CMH", "Cleveland", "克利夫兰", "克利夫蘭", "CLE", "Pittsburgh", "匹兹堡", "匹茲堡", "PIT", "St Louis", "Saint Louis", "圣路易斯", "聖路易斯", "STL", "Baltimore", "巴尔的摩", "巴爾的摩", "BWI", "Honolulu", "檀香山", "HNL", "Anchorage", "安克雷奇", "ANC", "Alaska", "阿拉斯加", "Hawaii", "夏威夷", "Buffalo", "布法罗", "布法羅", "BUF", "Raleigh", "罗利", "羅利", "RDU", "Richmond", "里士满", "里士滿", "RIC", "Jacksonville", "杰克逊维尔", "傑克遜維爾", "JAX", "New Orleans", "新奥尔良", "新奧爾良", "MSY", "Memphis", "孟菲斯", "MEM", "Oklahoma City", "俄克拉何马城", "俄克拉何馬城", "OKC", "Tucson", "图森", "圖森", "TUS", "Fresno", "弗雷斯诺", "弗雷斯諾", "FAT", "Omaha", "奥马哈", "奧馬哈", "OMA", "Tulsa", "塔尔萨", "塔爾薩", "TUL", "Boise", "博伊西", "BOI", "Spokane", "斯波坎", "GEG", "Des Moines", "得梅因", "DSM", "Albuquerque", "阿尔伯克基", "阿爾伯克基", "ABQ", "El Paso", "埃尔帕索", "埃爾帕索", "ELP", "Fort Lauderdale", "劳德代尔堡", "勞德代爾堡", "FLL", "West Palm Beach", "西棕榈滩", "西棕櫚灘", "PBI", "Charleston", "查尔斯顿", "查爾斯頓", "CHS", "Savannah", "萨凡纳", "薩凡納", "SAV", "Reno", "里诺", "里諾", "RNO", "Fargo", "法尔戈", "法爾戈", "FAR", "Sioux Falls", "苏福尔斯", "蘇福爾斯", "FSD", "Billings", "比灵斯", "比靈斯", "BIL", "Burlington", "伯灵顿", "伯靈頓", "BTV", "Portland Maine", "缅因波特兰", "緬因波特蘭", "PWM", "US"],
  ["🇨🇦 加拿大", "Canada", "Toronto", "多伦多", "多倫多", "YYZ", "YTZ", "Vancouver", "温哥华", "溫哥華", "YVR", "Montreal", "Montréal", "蒙特利尔", "蒙特利爾", "YUL", "Calgary", "卡尔加里", "卡爾加里", "YYC", "Ottawa", "渥太华", "渥太華", "YOW", "Edmonton", "埃德蒙顿", "埃德蒙頓", "YEG", "Winnipeg", "温尼伯", "溫尼伯", "YWG", "Quebec City", "魁北克", "YQB", "Halifax", "哈利法克斯", "YHZ", "Victoria", "维多利亚", "維多利亞", "YYJ", "Saskatoon", "萨斯卡通", "薩斯卡通", "YXE", "Regina", "里贾纳", "里賈納", "YQR", "Waterloo", "滑铁卢", "滑鐵盧", "YKF", "Kelowna", "基洛纳", "基洛納", "YLW", "CA"],
  ["🇲🇽 墨西哥", "Mexico", "MEX", "Mexico City", "墨西哥城", "NLU", "Guadalajara", "瓜达拉哈拉", "瓜達拉哈拉", "GDL", "Monterrey", "蒙特雷", "MTY", "Cancun", "Cancún", "坎昆", "CUN", "Tijuana", "蒂华纳", "蒂華納", "TIJ", "Puebla", "普埃布拉", "PBC", "Merida", "Mérida", "梅里达", "梅里達", "MID", "Queretaro", "Querétaro", "克雷塔罗", "克雷塔羅", "QRO", "Leon", "León", "莱昂", "萊昂", "BJX", "Juarez", "Juárez", "华雷斯", "華雷斯", "CJS", "Toluca", "托卢卡", "托盧卡", "TLC", "MX"],
  ["🇬🇹 危地马拉", "危地馬拉", "Guatemala", "GTM", "Guatemala City", "危地马拉城", "危地馬拉城", "GUA", "GT"],
  ["🇧🇿 伯利兹", "伯利茲", "Belize", "BLZ", "Belmopan", "贝尔莫潘", "貝爾莫潘", "Belize City", "伯利兹城", "伯利茲城", "BZE", "BZ"],
  ["🇭🇳 洪都拉斯", "Honduras", "Tegucigalpa", "特古西加尔巴", "特古西加爾巴", "TGU", "XPL", "San Pedro Sula", "圣佩德罗苏拉", "聖佩德羅蘇拉", "SAP", "HN"],
  ["🇸🇻 萨尔瓦多", "薩爾瓦多", "El Salvador", "SLV", "San Salvador", "圣萨尔瓦多", "聖薩爾瓦多", "SAL", "SV"],
  ["🇳🇮 尼加拉瓜", "Nicaragua", "NIC", "Managua", "马那瓜", "馬那瓜", "MGA", "NI"],
  ["🇨🇷 哥斯达黎加", "哥斯達黎加", "Costa Rica", "CRI", "SJO", "利韦里亚", "利韋里亞", "LIR", "CR"],
  ["🇵🇦 巴拿马", "巴拿馬", "Panama", "PAN", "Panama City", "巴拿马城", "巴拿馬城", "PTY", "PAC", "Colon", "Colón", "PA"],
  ["🇨🇺 古巴", "Cuba", "CUB", "Havana", "哈瓦那", "HAV", "Santiago de Cuba", "SCU", "Varadero", "巴拉德罗", "巴拉德羅", "VRA", "CU"],
  ["🇩🇴 多米尼加", "多明尼加", "Dominican Republic", "DOM", "Santo Domingo", "圣多明各", "聖多明各", "SDQ", "Punta Cana", "蓬塔卡纳", "蓬塔卡納", "PUJ", "Santiago de los Caballeros", "STI", "DO"],
  ["🇭🇹 海地", "Haiti", "HTI", "Port-au-Prince", "太子港", "PAP", "Cap-Haitien", "Cap-Haïtien", "海地角", "CAP", "HT"],
  ["🇯🇲 牙买加", "牙買加", "Jamaica", "JAM", "Kingston", "金斯敦", "KIN", "Montego Bay", "蒙特哥贝", "蒙特哥貝", "MBJ", "JM"],
  ["🇧🇸 巴哈马", "巴哈馬", "Bahamas", "BHS", "Nassau", "拿骚", "拿騷", "NAS", "Freeport", "自由港", "FPO", "BS"],
  ["🇧🇧 巴巴多斯", "Barbados", "BRB", "Bridgetown", "布里奇顿", "布里奇頓", "BGI", "BB"],
  ["🇹🇹 特立尼达和多巴哥", "特立尼達和多巴哥", "Trinidad and Tobago", "TTO", "Port of Spain", "西班牙港", "POS", "San Fernando", "圣费尔南多", "聖費爾南多", "TT"],
  ["🇱🇨 圣卢西亚", "聖盧西亞", "Saint Lucia", "Castries", "卡斯特里", "SLU", "UVF", "LC"],
  ["🇻🇨 圣文森特和格林纳丁斯", "聖文森特和格林納丁斯", "Saint Vincent", "VCT", "Kingstown", "SVD", "VC"],
  ["🇬🇩 格林纳达", "格林納達", "Grenada", "GRD", "St George's", "Saint George's", "圣乔治", "聖喬治", "GND", "GD"],
  ["🇦🇬 安提瓜和巴布达", "安提瓜和巴布達", "Antigua and Barbuda", "ATG", "St John's", "Saint John's", "圣约翰", "聖約翰", "ANU", "AG"],
  ["🇩🇲 多米尼克", "Dominica", "DMA", "Roseau", "罗索", "羅索", "DM"],
  ["🇰🇳 圣基茨和尼维斯", "聖基茨和尼維斯", "Saint Kitts and Nevis", "KNA", "Basseterre", "巴斯特尔", "巴斯特爾", "SKB", "KN"],
  ["🇵🇷 波多黎各", "Puerto Rico", "PRI", "San Juan", "圣胡安", "聖胡安", "SJU", "Ponce", "庞塞", "龐塞", "Mayaguez", "Mayagüez", "马亚圭斯", "馬亞圭斯", "MAZ", "PR"],
  ["🇻🇮 美属维尔京群岛", "美屬維爾京群島", "维尔京群岛", "維爾京群島", "US Virgin Islands", "Virgin Islands", "VIR", "Charlotte Amalie", "夏洛特阿马利亚", "夏洛特阿馬利亞", "STT", "Saint Croix", "圣克罗伊", "聖克羅伊", "STX", "VI"],
  ["🇬🇺 关岛", "關島", "Guam", "GUM", "Hagatna", "Hagåtña", "阿加尼亚", "阿加尼亞", "GU"],
  ["🇦🇸 美属萨摩亚", "美屬薩摩亞", "American Samoa", "ASM", "Pago Pago", "帕果帕果", "PPG", "AS"],
  ["🇲🇵 北马里亚纳", "北馬里亞納", "Northern Mariana Islands", "MNP", "Saipan", "塞班", "塞班島", "SPN", "MP"],
  ["🇬🇱 格陵兰", "格陵蘭", "Greenland", "GRL", "Nuuk", "努克", "GOH", "Ilulissat", "伊卢利萨特", "伊盧利薩特", "JAV", "GL"],
  ["🇧🇲 百慕大", "Bermuda", "BMU", "Hamilton", "哈密尔顿", "哈密爾頓", "BDA", "BM"],
  ["🇰🇾 开曼群岛", "開曼群島", "Cayman Islands", "CYM", "George Town", "GCM", "KY"],
  ["🇻🇬 英属维尔京群岛", "英屬維爾京群島", "British Virgin Islands", "VGB", "Road Town", "罗德城", "羅德城", "EIS", "VG"],
  ["🇦🇮 安圭拉", "Anguilla", "AIA", "The Valley", "瓦利", "AXA", "AI"],
  ["🇲🇸 蒙特塞拉特", "Montserrat", "MSR", "Plymouth", "普利茅斯", "Brades", "布拉兹", "布拉茲", "MNI", "MS"],
  ["🇹🇨 特克斯和凯科斯", "特克斯和凱科斯", "Turks and Caicos", "TCA", "Providenciales", "普罗维登西亚莱斯", "普羅維登西亞萊斯", "PLS", "Grand Turk", "大特克", "GDT", "TC"],
  ["🇦🇼 阿鲁巴", "阿魯巴", "Aruba", "ABW", "Oranjestad", "奥拉涅斯塔德", "奧拉涅斯塔德", "AUA", "AW"],
  ["🇨🇼 库拉索", "庫拉索", "Curacao", "Curaçao", "CUW", "Willemstad", "威廉斯塔德", "CUR", "CW"],
  ["🇸🇽 圣马丁", "聖馬丁", "Sint Maarten", "SXM", "Philipsburg", "菲利普斯堡", "SX"],
  ["🇧🇶 荷兰加勒比区", "荷蘭加勒比區", "Bonaire", "博奈尔", "博奈爾", "Sint Eustatius", "圣尤斯特歇斯", "聖尤斯特歇斯", "Saba", "萨巴", "薩巴", "BES", "Kralendijk", "克拉伦代克", "克拉倫代克", "BON", "BQ"],
  ["🇲🇫 法属圣马丁", "法屬聖馬丁", "Saint Martin", "MAF", "Marigot", "马里戈", "馬里戈", "SFG", "MF"],
  ["🇧🇱 圣巴泰勒米", "聖巴泰勒米", "Saint Barthelemy", "Saint Barthélemy", "BLM", "Gustavia", "古斯塔维亚", "古斯塔維亞", "SBH", "BL"],
  ["🇬🇵 瓜德罗普", "瓜德羅普", "Guadeloupe", "GLP", "Pointe-a-Pitre", "Pointe-à-Pitre", "皮特尔角", "皮特爾角", "PTP", "Basse-Terre", "GP"],
  ["🇲🇶 马提尼克", "馬提尼克", "Martinique", "MTQ", "Fort-de-France", "法兰西堡", "法蘭西堡", "FDF", "MQ"],
  ["🇵🇲 圣皮埃尔和密克隆", "聖皮埃爾和密克隆", "Saint Pierre and Miquelon", "SPM", "Saint-Pierre", "圣皮埃尔", "聖皮埃爾", "FSP", "PM"],
  ["🇧🇷 巴西", "Brazil", "BRA", "Sao Paulo", "São Paulo", "圣保罗", "聖保羅", "GRU", "CGH", "Rio de Janeiro", "里约热内卢", "里約熱內盧", "GIG", "SDU", "Brasilia", "Brasília", "巴西利亚", "巴西利亞", "BSB", "Salvador", "SSA", "Fortaleza", "福塔莱萨", "福塔萊薩", "FOR", "Belo Horizonte", "贝洛奥里藏特", "貝洛奧里藏特", "CNF", "Manaus", "马瑙斯", "馬瑙斯", "MAO", "Curitiba", "库里蒂巴", "庫里蒂巴", "CWB", "Recife", "累西腓", "REC", "Porto Alegre", "阿雷格里港", "POA", "Belem", "Belém", "贝伦", "貝倫", "Goiania", "Goiânia", "戈亚尼亚", "戈亞尼亞", "GYN", "Campinas", "坎皮纳斯", "坎皮納斯", "VCP", "BR"],
  ["🇦🇷 阿根廷", "Argentina", "ARG", "Buenos Aires", "布宜诺斯艾利斯", "布宜諾斯艾利斯", "EZE", "AEP", "Cordoba", "Córdoba", "科尔多瓦", "科爾多瓦", "COR", "Rosario", "罗萨里奥", "羅薩里奧", "ROS", "Mendoza", "门多萨", "門多薩", "MDZ", "La Plata", "拉普拉塔", "Mar del Plata", "马德普拉塔", "馬德普拉塔", "MDQ", "Bariloche", "巴里洛切", "BRC", "Ushuaia", "乌斯怀亚", "烏斯懷亞", "USH", "Salta", "萨尔塔", "薩爾塔", "SLA", "Tucuman", "Tucumán", "图库曼", "圖庫曼", "TUC", "AR"],
  ["🇨🇱 智利", "Chile", "CHL", "Santiago", "SCL", "Valparaiso", "Valparaíso", "瓦尔帕莱索", "瓦爾帕萊索", "Concepcion", "Concepción", "康塞普西翁", "CCP", "Antofagasta", "安托法加斯塔", "ANF", "Puerto Montt", "蒙特港", "PMC", "Punta Arenas", "蓬塔阿雷纳斯", "蓬塔阿雷納斯", "PUQ", "CL"],
  ["🇵🇪 秘鲁", "秘魯", "Peru", "Lima", "利马", "利馬", "LIM", "Arequipa", "阿雷基帕", "AQP", "Cusco", "库斯科", "庫斯科", "CUZ", "Trujillo", "特鲁希略", "特魯希略", "TRU", "Chiclayo", "奇克拉约", "奇克拉約", "CIX", "Iquitos", "伊基托斯", "IQT", "Piura", "皮乌拉", "皮烏拉", "PIU", "PE"],
  ["🇨🇴 哥伦比亚", "哥倫比亞", "Colombia", "COL", "Bogota", "Bogotá", "波哥大", "BOG", "Medellin", "Medellín", "麦德林", "麥德林", "MDE", "Cali", "卡利", "CLO", "Barranquilla", "巴兰基亚", "巴蘭基亞", "BAQ", "Cartagena", "卡塔赫纳", "卡塔赫納", "CTG", "Bucaramanga", "布卡拉曼加", "BGA", "Pereira", "佩雷拉", "PEI", "Santa Marta", "圣玛尔塔", "聖瑪爾塔", "CO"],
  ["🇻🇪 委内瑞拉", "委內瑞拉", "Venezuela", "VEN", "Caracas", "加拉加斯", "CCS", "Maracaibo", "马拉开波", "馬拉開波", "VLN", "Barquisimeto", "巴基西梅托", "BRM", "Maracay", "马拉凯", "馬拉凱", "Ciudad Guayana", "圭亚那城", "圭亞那城", "PZO", "VE"],
  ["🇪🇨 厄瓜多尔", "厄瓜多爾", "Ecuador", "ECU", "Quito", "基多", "UIO", "Guayaquil", "瓜亚基尔", "瓜亞基爾", "GYE", "Cuenca", "昆卡", "CUE", "Galapagos", "Galápagos", "加拉帕戈斯", "Baltra", "巴尔特拉", "巴爾特拉", "GPS", "EC"],
  ["🇧🇴 玻利维亚", "玻利維亞", "Bolivia", "BOL", "La Paz", "拉巴斯", "LPB", "Santa Cruz", "圣克鲁斯", "聖克魯斯", "VVI", "Sucre", "苏克雷", "蘇克雷", "SRE", "Cochabamba", "科恰班巴", "CBB", "El Alto", "埃尔阿尔托", "埃爾阿爾托", "BO"],
  ["🇵🇾 巴拉圭", "Paraguay", "PRY", "Asuncion", "Asunción", "亚松森", "亞松森", "ASU", "Ciudad del Este", "东方市", "東方市", "AGT", "Encarnacion", "Encarnación", "恩卡纳西翁", "恩卡納西翁", "PY"],
  ["🇺🇾 乌拉圭", "烏拉圭", "Uruguay", "URY", "Montevideo", "蒙得维的亚", "蒙得維的亞", "MVD", "Punta del Este", "埃斯特角城", "PDP", "Salto", "萨尔托", "薩爾托", "UY"],
  ["🇬🇾 圭亚那", "圭亞那", "Guyana", "GUY", "Georgetown", "乔治敦", "喬治敦", "GY"],
  ["🇸🇷 苏里南", "蘇里南", "Suriname", "SUR", "Paramaribo", "帕拉马里博", "帕拉馬里博", "PBM", "SR"],
  ["🇬🇫 法属圭亚那", "法屬圭亞那", "French Guiana", "GUF", "Cayenne", "卡宴", "CAY", "Kourou", "库鲁", "庫魯", "GF"],
  ["🇫🇰 福克兰群岛", "福克蘭群島", "Falkland Islands", "FLK", "Stanley", "斯坦利", "PSY", "MPN", "FK"],
  ["🇪🇬 埃及", "Egypt", "EGY", "Cairo", "开罗", "開羅", "CAI", "Alexandria", "亚历山大", "亞歷山大", "HBE", "Giza", "吉萨", "吉薩", "Sharm el Sheikh", "沙姆沙伊赫", "SSH", "Hurghada", "赫尔格达", "赫爾格達", "HRG", "Luxor", "卢克索", "盧克索", "LXR", "Aswan", "阿斯旺", "ASW", "EG"],
  ["🇱🇾 利比亚", "利比亞", "Libya", "LBY", "Tripoli", "的黎波里", "TIP", "Benghazi", "班加西", "Misrata", "米苏拉塔", "米蘇拉塔", "MRA", "LY"],
  ["🇹🇳 突尼斯", "突尼西亞", "Tunisia", "TUN", "Tunis", "突尼斯市", "Sfax", "斯法克斯", "SFA", "Sousse", "苏塞", "蘇塞", "Djerba", "杰尔巴", "傑爾巴", "DJE", "TN"],
  ["🇩🇿 阿尔及利亚", "阿爾及利亞", "Algeria", "DZA", "Algiers", "阿尔及尔", "阿爾及爾", "ALG", "Oran", "ORN", "Constantine", "君士坦丁", "CZL", "Annaba", "安纳巴", "安納巴", "AAE", "DZ"],
  ["🇲🇦 摩洛哥", "Morocco", "MAR", "Casablanca", "卡萨布兰卡", "卡薩布蘭卡", "CMN", "Rabat", "拉巴特", "RBA", "Marrakech", "马拉喀什", "馬拉喀什", "RAK", "Agadir", "阿加迪尔", "阿加迪爾", "AGA", "Tangier", "丹吉尔", "丹吉爾", "TNG", "Fes", "Fez", "非斯", "MA"],
  ["🇪🇭 西撒哈拉", "Western Sahara", "ESH", "Laayoune", "阿尤恩", "EUN", "Dakhla", "达赫拉", "達赫拉", "VIL", "EH"],
  ["🇲🇷 毛里塔尼亚", "毛里塔尼亞", "Mauritania", "MRT", "Nouakchott", "努瓦克肖特", "NKC", "Nouadhibou", "努瓦迪布", "NDB", "MR"],
  ["🇲🇱 马里", "馬里", "Mali", "MLI", "Bamako", "巴马科", "巴馬科", "BKO", "Timbuktu", "廷巴克图", "廷巴克圖", "TOM", "ML"],
  ["🇧🇫 布基纳法索", "布基納法索", "Burkina Faso", "BFA", "Ouagadougou", "瓦加杜古", "OUA", "Bobo-Dioulasso", "博博迪乌拉索", "博博迪烏拉索", "BOY", "BF"],
  ["🇳🇪 尼日尔", "尼日爾", "Niger", "NER", "Niamey", "尼亚美", "尼亞美", "NIM", "Agadez", "阿加德兹", "阿加德茲", "AJY", "NE"],
  ["🇳🇬 尼日利亚", "尼日利亞", "Nigeria", "NGA", "Lagos", "拉各斯", "LOS", "Abuja", "阿布贾", "阿布賈", "ABV", "Kano", "卡诺", "卡諾", "KAN", "Port Harcourt", "哈科特港", "PHC", "Ibadan", "伊巴丹", "Benin City", "贝宁城", "貝寧城", "BNI", "NG"],
  ["🇧🇯 贝宁", "貝寧", "Benin", "BEN", "Porto-Novo", "波多诺伏", "Cotonou", "科托努", "COO", "Parakou", "帕拉库", "帕拉庫", "PKO", "BJ"],
  ["🇹🇬 多哥", "Togo", "TGO", "Lome", "Lomé", "洛美", "LFW", "Kara", "卡拉", "TG"],
  ["🇬🇭 加纳", "加納", "Ghana", "GHA", "Accra", "阿克拉", "ACC", "Kumasi", "库马西", "庫馬西", "KMS", "Tamale", "塔马利", "塔馬利", "TML", "Takoradi", "塔科拉迪", "TKD", "GH"],
  ["🇨🇮 科特迪瓦", "象牙海岸", "Cote d'Ivoire", "Côte d'Ivoire", "Ivory Coast", "CIV", "Abidjan", "阿比让", "阿比讓", "ABJ", "Yamoussoukro", "亚穆苏克罗", "亞穆蘇克羅", "ASK", "Bouake", "Bouaké", "布瓦凯", "布瓦凱", "BYK", "CI"],
  ["🇱🇷 利比里亚", "利比里亞", "Liberia", "LBR", "Monrovia", "蒙罗维亚", "蒙羅維亞", "ROB", "MLW", "LR"],
  ["🇸🇱 塞拉利昂", "Sierra Leone", "SLE", "Freetown", "弗里敦", "FNA", "SL"],
  ["🇬🇳 几内亚", "幾內亞", "Guinea", "GIN", "Conakry", "科纳克里", "科納克里", "CKY", "Kankan", "康康", "NZE", "GN"],
  ["🇬🇼 几内亚比绍", "幾內亞比紹", "Guinea-Bissau", "GNB", "Bissau", "比绍", "比紹", "OXB", "GW"],
  ["🇸🇳 塞内加尔", "塞內加爾", "Senegal", "SEN", "Dakar", "达喀尔", "達喀爾", "DSS", "DKR", "Saint-Louis", "圣路易", "聖路易", "XLS", "Thies", "Thiès", "捷斯", "SN"],
  ["🇬🇲 冈比亚", "岡比亞", "Gambia", "GMB", "Banjul", "班珠尔", "班珠爾", "BJL", "Serekunda", "塞雷昆达", "塞雷昆達", "GM"],
  ["🇨🇻 佛得角", "Cabo Verde", "Cape Verde", "CPV", "Praia", "普拉亚", "普拉亞", "RAI", "Mindelo", "明德卢", "明德盧", "VXE", "萨尔", "薩爾", "SID", "CV"],
  ["🇸🇹 圣多美和普林西比", "聖多美和普林西比", "Sao Tome and Principe", "São Tomé and Príncipe", "STP", "Sao Tome", "São Tomé", "圣多美", "聖多美", "TMS", "ST"],
  ["🇬🇶 赤道几内亚", "赤道幾內亞", "Equatorial Guinea", "GNQ", "Malabo", "马拉博", "馬拉博", "SSG", "Bata", "巴塔", "BSG", "GQ"],
  ["🇬🇦 加蓬", "Gabon", "GAB", "Libreville", "利伯维尔", "利伯維爾", "LBV", "Port-Gentil", "让蒂尔港", "讓蒂爾港", "POG", "GA"],
  ["🇨🇬 刚果共和国", "剛果共和國", "刚果布", "剛果布", "Congo Republic", "Republic of Congo", "COG", "Brazzaville", "布拉柴维尔", "布拉柴維爾", "BZV", "Pointe-Noire", "黑角", "PNR", "CG"],
  ["🇨🇩 刚果民主共和国", "剛果民主共和國", "刚果金", "剛果金", "DR Congo", "Democratic Republic of Congo", "COD", "Kinshasa", "金沙萨", "金沙薩", "FIH", "Lubumbashi", "卢本巴希", "盧本巴希", "FBM", "Goma", "戈马", "戈馬", "GOM", "Mbuji-Mayi", "姆布吉马伊", "姆布吉馬伊", "MJM", "CD"],
  ["🇦🇴 安哥拉", "Angola", "AGO", "Luanda", "罗安达", "羅安達", "LAD", "Huambo", "万博", "萬博", "NOV", "Lubango", "卢班戈", "盧班戈", "SDD", "Cabinda", "卡宾达", "卡賓達", "CAB", "AO"],
  ["🇿🇲 赞比亚", "贊比亞", "Zambia", "ZMB", "Lusaka", "卢萨卡", "盧薩卡", "LUN", "Ndola", "恩多拉", "NLA", "Kitwe", "基特韦", "基特韋", "KIW", "Livingstone", "利文斯敦", "LVI", "ZM"],
  ["🇿🇼 津巴布韦", "津巴布韋", "Zimbabwe", "ZWE", "Harare", "哈拉雷", "HRE", "Bulawayo", "布拉瓦约", "布拉瓦約", "BUQ", "Victoria Falls", "维多利亚瀑布", "維多利亞瀑布", "VFA", "ZW"],
  ["🇧🇼 博茨瓦纳", "博茨瓦納", "Botswana", "BWA", "Gaborone", "哈博罗内", "哈博羅內", "GBE", "Francistown", "弗朗西斯敦", "FRW", "Maun", "马翁", "馬翁", "MUB", "BW"],
  ["🇳🇦 纳米比亚", "納米比亞", "Namibia", "NAM", "Windhoek", "温得和克", "溫得和克", "WDH", "Walvis Bay", "鲸湾港", "鯨灣港", "WVB", "Swakopmund", "斯瓦科普蒙德", "NA"],
  ["🇿🇦 南非", "South Africa", "ZAF", "Johannesburg", "约翰内斯堡", "約翰內斯堡", "JNB", "Cape Town", "开普敦", "開普敦", "CPT", "Durban", "德班", "DUR", "Pretoria", "比勒陀利亚", "比勒陀利亞", "Port Elizabeth", "Gqeberha", "伊丽莎白港", "伊麗莎白港", "PLZ", "Bloemfontein", "布隆方丹", "BFN", "ZA"],
  ["🇱🇸 莱索托", "萊索托", "Lesotho", "LSO", "Maseru", "马塞卢", "馬塞盧", "MSU", "LS"],
  ["🇸🇿 埃斯瓦蒂尼", "斯威士兰", "斯威士蘭", "Eswatini", "Swaziland", "SWZ", "Mbabane", "姆巴巴内", "姆巴巴內", "Manzini", "曼齐尼", "曼齊尼", "SHO", "SZ"],
  ["🇲🇿 莫桑比克", "Mozambique", "MOZ", "Maputo", "马普托", "馬普托", "MPM", "Beira", "贝拉", "貝拉", "BEW", "Nampula", "楠普拉", "APL", "Tete", "太特", "TET", "MZ"],
  ["🇲🇬 马达加斯加", "馬達加斯加", "Madagascar", "MDG", "Antananarivo", "安塔那那利佛", "TNR", "Toamasina", "图阿马西纳", "圖阿馬西納", "TMM", "Antsirabe", "安齐拉贝", "安齊拉貝", "Mahajanga", "马哈赞加", "馬哈贊加", "MJN", "MG"],
  ["🇲🇼 马拉维", "馬拉威", "Malawi", "MWI", "Lilongwe", "利隆圭", "LLW", "Blantyre", "布兰太尔", "布蘭太爾", "MW"],
  ["🇲🇺 毛里求斯", "毛里裘斯", "Mauritius", "MUS", "Port Louis", "路易港", "MRU", "SSR", "MU"],
  ["🇸🇨 塞舌尔", "塞舌爾", "Seychelles", "SYC", "SEZ", "Mahe", "Mahé", "马埃", "馬埃", "SC"],
  ["🇰🇲 科摩罗", "科摩羅", "Comoros", "COM", "Moroni", "莫罗尼", "莫羅尼", "HAH", "Anjouan", "昂儒昂", "AJN", "KM"],
  ["🇾🇹 马约特", "馬約特", "Mayotte", "MYT", "Mamoudzou", "马穆楚", "馬穆楚", "YT"],
  ["🇷🇪 留尼汪", "留尼旺", "Reunion", "Réunion", "REU", "Saint-Denis", "圣但尼", "聖但尼", "RUN", "RE"],
  ["🇰🇪 肯尼亚", "肯亞", "Kenya", "KEN", "Nairobi", "内罗毕", "內羅畢", "NBO", "WIL", "Mombasa", "蒙巴萨", "蒙巴薩", "MBA", "Kisumu", "基苏木", "基蘇木", "KIS", "Eldoret", "埃尔多雷特", "埃爾多雷特", "EDL", "Nakuru", "纳库鲁", "納庫魯", "KE"],
  ["🇹🇿 坦桑尼亚", "坦尚尼亞", "Tanzania", "TZA", "Dar es Salaam", "达累斯萨拉姆", "達累斯薩拉姆", "DAR", "Dodoma", "多多马", "多多馬", "DOD", "Arusha", "阿鲁沙", "阿魯沙", "ARK", "JRO", "Zanzibar", "桑给巴尔", "桑給巴爾", "ZNZ", "Mwanza", "姆万扎", "姆萬扎", "MWZ", "TZ"],
  ["🇺🇬 乌干达", "烏干達", "Uganda", "UGA", "Kampala", "坎帕拉", "Entebbe", "恩德培", "EBB", "Gulu", "古卢", "古盧", "ULU", "Mbarara", "姆巴拉拉", "UG"],
  ["🇷🇼 卢旺达", "盧安達", "Rwanda", "RWA", "Kigali", "基加利", "KGL", "Huye", "胡耶", "RW"],
  ["🇧🇮 布隆迪", "Burundi", "BDI", "Gitega", "基特加", "Bujumbura", "布琼布拉", "布瓊布拉", "BJM", "BI"],
  ["🇸🇸 南苏丹", "南蘇丹", "South Sudan", "SSD", "Juba", "朱巴", "JUB", "Wau", "瓦乌", "瓦烏", "WUU", "Malakal", "马拉卡尔", "馬拉卡爾", "MAK", "SS"],
  ["🇸🇩 苏丹", "蘇丹", "Sudan", "SDN", "Khartoum", "喀土穆", "KRT", "Port Sudan", "苏丹港", "蘇丹港", "PZU", "Omdurman", "恩图曼", "恩圖曼", "Nyala", "尼亚拉", "尼亞拉", "UYL", "SD"],
  ["🇪🇹 埃塞俄比亚", "衣索比亞", "Ethiopia", "ETH", "Addis Ababa", "亚的斯亚贝巴", "亞的斯亞貝巴", "ADD", "Dire Dawa", "德雷达瓦", "德雷達瓦", "DIR", "Mekelle", "梅克莱", "梅克萊", "MQX", "Gondar", "贡德尔", "貢德爾", "GDQ", "Bahir Dar", "巴赫达尔", "巴赫達爾", "BJR", "ET"],
  ["🇪🇷 厄立特里亚", "厄立特里亞", "Eritrea", "ERI", "Asmara", "阿斯马拉", "阿斯馬拉", "Massawa", "马萨瓦", "馬薩瓦", "MSW", "ER"],
  ["🇩🇯 吉布提", "Djibouti", "DJI", "Djibouti City", "吉布提市", "JIB", "DJ"],
  ["🇸🇴 索马里", "索馬里", "Somalia", "SOM", "Mogadishu", "摩加迪沙", "MGQ", "Hargeisa", "哈尔格萨", "哈爾格薩", "HGA", "Garowe", "加罗韦", "加羅韋", "GGR", "Kismayo", "基斯马尤", "基斯馬尤", "KMU", "SO"],
  ["🇨🇫 中非共和国", "中非共和國", "中非", "Central African Republic", "CAF", "Bangui", "班吉", "BGF", "CF"],
  ["🇨🇲 喀麦隆", "Cameroon", "CMR", "Yaounde", "Yaoundé", "雅温得", "雅溫得", "NSI", "Douala", "杜阿拉", "DLA", "Garoua", "加鲁阿", "加魯阿", "GOU", "Bamenda", "巴门达", "巴門達", "BPC", "CM"],
  ["🇹🇩 乍得", "Chad", "TCD", "NDjamena", "N'Djamena", "恩贾梅纳", "恩賈梅納", "NDJ", "Moundou", "蒙杜", "MQQ", "Sarh", "SRH", "TD"],
  ["🇦🇺 澳大利亚", "澳洲", "Australia", "Sydney", "悉尼", "SYD", "Melbourne", "墨尔本", "墨爾本", "MEL", "Brisbane", "布里斯班", "BNE", "Perth", "珀斯", "PER", "Adelaide", "阿德莱德", "阿德萊德", "ADL", "Canberra", "堪培拉", "CBR", "Gold Coast", "黄金海岸", "黃金海岸", "OOL", "Darwin", "达尔文", "達爾文", "DRW", "Hobart", "霍巴特", "HBA", "Cairns", "凯恩斯", "凱恩斯", "CNS", "NTL", "Wollongong", "卧龙岗", "臥龍崗", "Geelong", "吉朗", "Sunshine Coast", "阳光海岸", "陽光海岸", "MCY", "Townsville", "汤斯维尔", "湯斯維爾", "TSV", "AU"],
  ["🇳🇿 新西兰", "紐西蘭", "New Zealand", "NZL", "Auckland", "奥克兰", "奧克蘭", "AKL", "Wellington", "惠灵顿", "惠靈頓", "WLG", "Christchurch", "基督城", "CHC", "HLZ", "Tauranga", "陶朗加", "TRG", "Dunedin", "但尼丁", "DUD", "Queenstown", "皇后镇", "皇后鎮", "ZQN", "Palmerston North", "北帕默斯顿", "北帕默斯頓", "PMR", "Nelson", "纳尔逊", "納爾遜", "NSN", "Rotorua", "罗托鲁瓦", "羅托魯瓦", "ROT", "NZ"],
  ["🇵🇬 巴布亚新几内亚", "巴布亞紐幾內亞", "Papua New Guinea", "PNG", "Port Moresby", "莫尔兹比港", "莫爾茲比港", "POM", "Lae", "莱城", "萊城", "Mount Hagen", "哈根山", "HGU", "Madang", "马当", "馬當", "MAG", "PG"],
  ["🇫🇯 斐济", "斐濟", "Fiji", "FJI", "Suva", "苏瓦", "蘇瓦", "SUV", "Nadi", "楠迪", "NAN", "Lautoka", "劳托卡", "勞托卡", "FJ"],
  ["🇸🇧 所罗门群岛", "索羅門群島", "Solomon Islands", "SLB", "Honiara", "霍尼亚拉", "霍尼亞拉", "HIR", "SB"],
  ["🇻🇺 瓦努阿图", "萬那杜", "Vanuatu", "VUT", "Port Vila", "维拉港", "維拉港", "VLI", "Luganville", "卢甘维尔", "盧甘維爾", "SON", "VU"],
  ["🇳🇨 新喀里多尼亚", "新喀里多尼亞", "New Caledonia", "NCL", "Noumea", "Nouméa", "努美阿", "NOU", "GEA", "NC"],
  ["🇵🇫 法属波利尼西亚", "法屬玻里尼西亞", "French Polynesia", "PYF", "Tahiti", "塔希提", "Papeete", "帕皮提", "PPT", "Bora Bora", "波拉波拉", "BOB", "Moorea", "Mo'orea", "莫雷阿", "PF"],
  ["🇼🇸 萨摩亚", "薩摩亞", "Samoa", "WSM", "Apia", "阿皮亚", "阿皮亞", "APW", "WS"],
  ["🇹🇴 汤加", "東加", "Tonga", "TON", "Nuku'alofa", "努库阿洛法", "努庫阿洛法", "TBU", "TO"],
  ["🇰🇮 基里巴斯", "Kiribati", "KIR", "Tarawa", "塔拉瓦", "TRW", "Kiritimati", "基里蒂马蒂", "基里蒂馬蒂", "CXI", "KI"],
  ["🇫🇲 密克罗尼西亚", "密克羅尼西亞", "Micronesia", "FSM", "Palikir", "帕利基尔", "帕利基爾", "Pohnpei", "波纳佩", "波納佩", "PNI", "Chuuk", "丘克", "TKK", "Yap", "雅浦", "Kosrae", "科斯雷", "KSA", "FM"],
  ["🇲🇭 马绍尔群岛", "馬紹爾群島", "Marshall Islands", "MHL", "Majuro", "马朱罗", "馬朱羅", "MAJ", "Kwajalein", "夸贾林", "誇賈林", "KWA", "MH"],
  ["🇵🇼 帕劳", "帛琉", "Palau", "PLW", "Ngerulmud", "恩格鲁穆德", "恩格魯穆德", "Koror", "科罗尔", "科羅爾", "ROR", "PW"],
  ["🇳🇷 瑙鲁", "諾魯", "Nauru", "NRU", "Yaren", "亚伦", "亞倫", "INU", "NR"],
  ["🇹🇻 图瓦卢", "吐瓦魯", "Tuvalu", "TUV", "Funafuti", "富纳富提", "富納富提", "FUN", "TV"],
  ["🇨🇰 库克群岛", "庫克群島", "Cook Islands", "COK", "Avarua", "阿瓦鲁阿", "阿瓦魯阿", "Rarotonga", "拉罗汤加", "拉羅湯加", "RAR", "CK"],
  ["🇳🇺 纽埃", "紐埃", "Niue", "NIU", "Alofi", "阿洛菲", "IUE", "NU"],
  ["🇹🇰 托克劳", "托克勞", "Tokelau", "TKL", "Nukunonu", "努库诺努", "努庫諾努", "TK"],
  ["🇼🇫 瓦利斯和富图纳", "瓦利斯和富圖納", "Wallis and Futuna", "WLF", "Mata-Utu", "马塔乌图", "馬塔烏圖", "WLS", "WF"],
  ["🇨🇽 圣诞岛", "聖誕島", "Christmas Island", "CXR", "Flying Fish Cove", "飞鱼湾", "飛魚灣", "XCH", "CX"],
  ["🇨🇨 科科斯群岛", "科科斯群島", "Cocos Islands", "Keeling Islands", "CCK", "West Island", "西岛", "西島", "CC"],
  ["🇳🇫 诺福克岛", "諾福克島", "Norfolk Island", "NFK", "NLK", "NF"],
  ["🇮🇴 英属印度洋领地", "英屬印度洋領地", "British Indian Ocean Territory", "IOT", "Diego Garcia", "迪戈加西亚", "迪戈加西亞", "NKW", "IO"],
  ["🇸🇭 圣赫勒拿", "聖赫倫那", "Saint Helena", "SHN", "Jamestown", "詹姆斯敦", "HLE", "Ascension Island", "阿森松岛", "阿森松島", "ASI", "Tristan da Cunha", "特里斯坦-达库尼亚", "特里斯坦-達庫尼亞", "SH"],
  ["🇬🇸 南乔治亚和南桑威奇", "南喬治亞和南桑威奇", "South Georgia", "South Sandwich Islands", "SGS", "King Edward Point", "爱德华国王角", "愛德華國王角", "GS"],
  ["🇧🇻 布韦岛", "布韋島", "Bouvet Island", "BVT", "BV"],
  ["🇭🇲 赫德岛和麦克唐纳群岛", "赫德島和麥克唐納群島", "Heard Island", "McDonald Islands", "HMD", "HM"],
  ["🇦🇶 南极洲", "南極洲", "Antarctica", "ATA", "McMurdo", "麦克默多", "麥克默多", "South Pole", "南极点", "南極點", "AQ"]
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
  /套餐(到期|剩余|剩餘|信息|流量|过期|過期)/, /流量重置\s*(剩余|剩餘|时间|時間|日期|日|[:：]|\d)/, /流量(包剩余|包剩餘)/, /重置(时间|時間|日期)/,
  // 距离下次重置剩余/下次重置/重置剩余（信息行；正常节点名不会带「下次重置」）
  /(距离|距離|距)?\s*(下次|下一次)\s*(流量)?\s*重置/, /重置\s*(剩余|剩餘)/,
  /(距离|距離|距)\s*[^，。]{0,6}重置\s*(剩余|剩餘|还有|還有)?\s*[:：]?\s*\d/,
  /重置日\s*[:：]/, /\d+\s*(号|號|日)\s*重置/, /重置流量/,
  /\b(next\s+reset|reset\s+in|days?\s+(until|to)\s+reset)\b/i,
  // 同类信息行：距离到期/到期剩余/剩余天数/有效期剩余
  /(距离|距離|距)\s*(套餐|订阅|訂閱)?\s*(到期|过期|過期|失效)/, /(到期|过期|過期)\s*(剩余|剩餘)/,
  /(剩余|剩餘)\s*(天数|天數)\s*[:：]?\s*\d/, /(有效期|套餐)\s*(剩余|剩餘)/,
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
// AI 域名表：全部归「AI」组（服务粒度分组，不再按单个 AI 产品拆子组）。
const AI_SERVICES = [
  { name: "ChatGPT", icon: ICONS.ai, test: "https://chatgpt.com/", domains: [
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "openaiapi-site.azureedge.net"
  ]},
  { name: "Claude", icon: ICONS.ai, test: "https://claude.ai/", domains: [
    "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"
  ]},
  { name: "Gemini", icon: ICONS.ai, test: "https://gemini.google.com/", domains: [
    "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
    "deepmind.google", "notebooklm.google.com", "bard.google.com",
    "ai.google.dev", "makersuite.google.com"
  ]},
  { name: "Grok", icon: ICONS.ai, test: "https://grok.com/", domains: [
    "x.ai", "grok.com"
  ]},
  { name: "Copilot", icon: ICONS.ai, test: "https://copilot.microsoft.com/", domains: [
    "copilot.microsoft.com", "copilot.com",
    "edgeservices.bing.com", "sydney.bing.com"
  ]},
  { name: "Perplexity", icon: ICONS.ai, test: "https://www.perplexity.ai/", domains: [
    "perplexity.ai", "pplx.ai"
  ]},
  { name: "Muse", icon: ICONS.ai, test: "https://www.meta.ai/", domains: [
    "meta.ai"
  ]},
  { name: "其他AI", icon: ICONS.ai, test: "https://huggingface.co/", domains: [
    "huggingface.co", "poe.com", "character.ai", "midjourney.com", "runwayml.com",
    "elevenlabs.io", "cursor.com", "cursor.sh", "mistral.ai", "cohere.com",
    "together.ai", "openrouter.ai", "groq.com", "replicate.com", "stability.ai",
    "suno.com", "you.com", "phind.com"
  ]}
];

const STREAMING_SERVICES = [
  { name: "YouTube", icon: ICONS.ai, test: "https://www.youtube.com/", domains: [
    "youtube.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "googlevideo.com", "ytimg.com", "yt.be"
  ]},
  { name: "Netflix", icon: ICONS.ai, test: "https://www.netflix.com/", domains: [
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com"
  ]},
  { name: "TikTok", icon: ICONS.ai, test: "https://www.tiktok.com/", domains: [
    "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly", "byteoversea.com",
    "ttlivecdn.com", "ttwstatic.com"
  ]},
  { name: "Spotify", icon: ICONS.ai, test: "https://open.spotify.com/", domains: [
    "spotify.com", "scdn.co", "spotifycdn.com"
  ]},
  { name: "Disney+", icon: ICONS.ai, test: "https://www.disneyplus.com/", domains: [
    "disneyplus.com", "bamgrid.com", "dssott.com"
  ]},
  { name: "Twitch", icon: ICONS.ai, test: "https://www.twitch.tv/", domains: [
    "twitch.tv", "ttvnw.net", "twitchcdn.net"
  ]},
  { name: "E-Hentai", icon: ICONS.ai, test: "https://e-hentai.org/", domains: [
    "e-hentai.org", "exhentai.org", "ehgt.org", "hath.network", "ehwiki.org",
    "ehtracker.org", "hentaiathome.net", "hentaiverse.org"
  ]},
  { name: "其他流媒体", icon: ICONS.ai, test: "https://www.hulu.com/", domains: [
    "max.com", "hbomax.com", "primevideo.com", "aiv-cdn.net", "tv.apple.com", "hulu.com",
    "paramountplus.com", "peacocktv.com", "crunchyroll.com", "soundcloud.com", "vimeo.com",
    "dailymotion.com", "bilibili.tv", "music.apple.com", "discoveryplus.com", "pluto.tv",
    "tubitv.com", "viki.com", "iq.com", "wetv.vip", "viu.com", "funimation.com"
  ]}
];

const SOCIAL_SERVICES = [
  { name: "Telegram", icon: ICONS.ai, test: "https://api.telegram.org/", domains: [
    "telegram.org", "t.me", "telegram.me", "telesco.pe",
    "telegram.dog", "graph.org", "telegra.ph"
  ]},
  { name: "X", icon: ICONS.ai, test: "https://x.com/", domains: [
    "x.com", "twitter.com", "twimg.com", "t.co"
  ]},
  { name: "Discord", icon: ICONS.ai, test: "https://discord.com/", domains: [
    "discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net", "discordcdn.com"
  ]},
  { name: "Instagram", icon: ICONS.ai, test: "https://www.instagram.com/", domains: [
    "instagram.com", "cdninstagram.com", "ig.me"
  ]},
  { name: "Facebook", icon: ICONS.ai, test: "https://www.facebook.com/", domains: [
    "facebook.com", "fbcdn.net", "fb.com", "fb.watch", "messenger.com",
    "meta.com", "threads.net", "threads.com"
  ]},
  { name: "WhatsApp", icon: ICONS.ai, test: "https://www.whatsapp.com/", domains: [
    "whatsapp.com", "whatsapp.net", "wa.me", "whatsapp.biz"
  ]},
  { name: "其他社交", icon: ICONS.ai, test: "https://www.reddit.com/", domains: [
    "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "snapchat.com", "snap.com",
    "sc-cdn.net", "pinterest.com", "pinimg.com", "linkedin.com", "licdn.com", "lnkd.in",
    "signal.org", "whispersystems.org", "line.me", "line-apps.com", "line-scdn.net",
    "medium.com", "quora.com", "substack.com", "tumblr.com", "bsky.app", "bsky.social", "mastodon.social"
  ]}
];

// 「谷歌」组（默认日本等适合地区，可单独选节点）：Google 全家桶统一出口，含商店页面 + 下载 CDN，
// 下载走 gvt1/gvt2/gvt3、dl.google.com、android.clients.google.com，以及
// rr---sn-*.xn--ngstr-lra8j.com（Google 缓存下载域名，googlevideo 别名）；
// 漏一个下载域名就会落到主代理、与谷歌组出口不一致而转圈/安装失败。
// 注：googlevideo.com 本体与 YouTube 共用，仍归 YouTube 组，不抢。
const GOOGLE = { name: "谷歌", icon: ICONS.google, test: "https://www.google.com/", domains: [
  "play.google.com", "play.googleapis.com", "play-fe.googleapis.com",
  "android.clients.google.com", "android.apis.google.com", "android.googleapis.com",
  "gvt1.com", "gvt2.com", "gvt3.com", "gvt1-cn.com", "gvt2-cn.com", "ggpht.com",
  "xn--ngstr-lra8j.com", "pack.google.com",
  "dl.google.com", "dl-ssl.google.com",
  "googleusercontent.com", "gstatic.com",
  "accounts.google.com", "payments.google.com", "oauth2.googleapis.com",
  "clients1.google.com", "clients2.google.com", "clients3.google.com",
  "clients4.google.com", "clients5.google.com", "clients6.google.com",
  "pki.google.com", "mtalk.google.com",
  "android-safebrowsing.google.com", "safebrowsing.google.com",
  "update.googleapis.com", "safebrowsing.googleapis.com", "www.googleapis.com",
  "clients.google.com", "fcm.googleapis.com", "firebaseinstallations.googleapis.com",
  // 全局模式正常、规则模式转圈的根因：谷歌相关流量分散在原 Play 组（日本）、
  // 开发组 google.com（跟主代理台湾）、广告集 REJECT、cn-ip 直连等多个出口，
  // 出口不一致下载会话失效。Google 全家桶统一归「谷歌」组同一出口；
  // Gemini/YouTube 等具体子域规则排在前面，不受影响。
  "google.com", "googleapis.com", "google.dev", "android.com", "1e100.net",
  // 纯广告/统计域名（doubleclick/googlesyndication/google-analytics 等）故意不收：
  // 收进「谷歌」组会排在广告规则集之前、广告拦不住；Play 下载不依赖它们
  "firebaseio.com", "crashlytics.com", "gvt0.com"
]};
// Play 下载 CDN 域名清单（已并入上方 GOOGLE.domains 走 fake-ip 域名路由）：
// 不要改真 IP——真 IP 后域名规则命不中，只能靠进程/google-ip 兜底，
// Google 缓存 IP 多不在 geoip 段内，易落 cn-ip 直连或兜底，出口不一致下载慢
const GOOGLE_DOWNLOAD_DOMAINS = [
  "xn--ngstr-lra8j.com", "gvt0.com", "gvt1.com", "gvt2.com", "gvt3.com",
  "gvt1-cn.com", "gvt2-cn.com", "dl.google.com", "dl-ssl.google.com", "pack.google.com"
];

const APPS = [
  { name: "游戏域名", icon: ICONS.ai, test: "https://store.steampowered.com/", domains: [
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "epicgames.com",
    "epicgames.dev", "unrealengine.com", "ea.com", "origin.com",
    "ubisoft.com", "battle.net", "blizzard.com", "xbox.com", "xboxlive.com", "playstation.com",
    "playstation.net", "nintendo.com", "nintendo.net", "gog.com", "riotgames.com", "leagueoflegends.com",
    "roblox.com", "rbxcdn.com", "minecraft.net", "minecraftservices.com", "mojang.com",
    "rockstargames.com", "hoyoverse.com", "riotcdn.net", "valorant.com", "activision.com",
    "callofduty.com", "supercell.com", "nianticlabs.com", "pokemon.com", "garena.com", "sega.com",
    "square-enix.com", "capcom.com", "bandainamcoent.com", "nintendo.co.jp",
    "valvesoftware.com", "steamcdn-a.akamaihd.net", "fortnite.com", "ubi.com",
    "curseforge.com", "modrinth.com", "nexusmods.com", "itch.io", "humblebundle.com"
  ]},
  { name: "开发域名", icon: ICONS.ai, test: "https://api.github.com/", domains: [
    "github.com", "githubusercontent.com", "githubassets.com", "github.io", "githubcopilot.com",
    "gitlab.com", "docker.com", "docker.io", "dockerusercontent.com", "npmjs.com", "npmjs.org",
    "yarnpkg.com", "pypi.org", "python.org", "kernel.org", "cloudflare.com", "workers.dev", "pages.dev",
    "stackoverflow.com",
    "jetbrains.com", "go.dev", "golang.org", "rust-lang.org", "apache.org", "maven.org", "gradle.org",
    "vercel.app", "vercel.com", "netlify.app", "netlify.com", "render.com", "railway.app",
    "supabase.co", "supabase.com", "visualstudio.com", "vscode.dev", "jsdelivr.net", "unpkg.com",
    "readthedocs.io", "gitbook.io", "hashicorp.com", "terraform.io", "kubernetes.io", "nodejs.org",
    "deno.land", "bun.sh", "brew.sh", "archlinux.org", "debian.org", "ubuntu.com", "mozilla.org",
    "crates.io", "rubygems.org", "nuget.org", "ghcr.io", "quay.io", "registry.k8s.io",
    "dl.k8s.io", "packagist.org", "pub.dev", "flutter.dev", "dart.dev"
  ]}
];

// 进程规则（Android 包名）：应用的裸 IP / 未知 CDN / UDP 通话语音不带域名，
// 域名规则管不到，进程规则把整个应用统一到对应组同一出口（谷歌组修 Play 的同一教训推广）。
// 排在广告规则集之后：应用内的广告域名先被拦，其余流量再按进程归组，不影响去广告。
// 桌面端进程名不是包名，这些规则不命中、无副作用。浏览器不收（网页按域名分流）。
const PROCESS_RULES = [
  // AI 子组
  ["com.openai.chatgpt", "AI"], ["com.anthropic.claude", "AI"],
  ["com.google.android.apps.bard", "AI"], ["ai.x.grok", "AI"],
  ["com.microsoft.copilot", "AI"], ["ai.perplexity.app.android", "AI"],
  ["com.facebook.stella", "AI"],
  // 流媒体服务组（无总组，无专属组的跟主代理）
  ["com.google.android.youtube", "YouTube"], ["com.netflix.mediaclient", "Netflix"],
  ["com.zhiliaoapp.musically", "TikTok"], ["com.ss.android.ugc.trill", "TikTok"],
  ["com.spotify.music", "Spotify"], ["com.disney.disneyplus", "主代理"],
  ["tv.twitch.android.app", "主代理"],
  ["com.amazon.avod.thirdpartyclient", "主代理"], ["com.hulu.plus", "主代理"],
  ["com.crunchyroll.crunchyroid", "主代理"],
  // 社交服务组（含通话/语音的裸 IP UDP；无总组，无专属组的跟主代理）
  ["org.telegram.messenger", "Telegram"], ["org.telegram.messenger.web", "Telegram"],
  ["org.thunderdog.challegram", "Telegram"], ["com.twitter.android", "X"],
  ["com.discord", "Discord"], ["com.instagram.android", "Meta"],
  ["com.instagram.barcelona", "Meta"], ["com.facebook.katana", "Meta"],
  ["com.facebook.lite", "Meta"], ["com.facebook.orca", "Meta"],
  ["com.whatsapp", "Meta"], ["com.whatsapp.w4b", "Meta"],
  ["com.reddit.frontpage", "主代理"], ["com.snapchat.android", "主代理"],
  ["com.pinterest", "主代理"], ["com.linkedin.android", "主代理"],
  ["org.thoughtcrime.securesms", "主代理"], ["jp.naver.line.android", "主代理"],
  // 游戏 / 开发（无总组，只有 Steam/GitHub 专属组）
  ["com.valvesoftware.android.steam.community", "Steam"], ["com.github.android", "GitHub"],
  // 谷歌全家桶（含商店/服务框架，等同全局模式对该应用的效果）
  ["com.android.vending", "谷歌"], ["com.google.android.gms", "谷歌"],
  ["com.google.android.gms.persistent", "谷歌"], ["com.google.android.gms.unstable", "谷歌"],
  ["com.google.android.gsf", "谷歌"], ["com.google.android.gm", "谷歌"],
  ["com.google.android.apps.docs", "谷歌"], ["com.google.android.apps.maps", "谷歌"],
  ["com.google.android.apps.photos", "谷歌"],
  ["com.google.android.googlequicksearchbox", "谷歌"],
  // 国内应用整体走「国内流量」（默认直连，免流切国内节点时一并跟随）；
  // 排在广告集之后，抖音等应用内广告域名仍先被拦
  ["com.tencent.mm", "国内流量"], ["com.tencent.mobileqq", "国内流量"],
  ["com.eg.android.AlipayGphone", "国内流量"], ["com.taobao.taobao", "国内流量"],
  ["com.jingdong.app.mall", "国内流量"], ["com.xunmeng.pinduoduo", "国内流量"],
  ["com.ss.android.ugc.aweme", "国内流量"], ["tv.danmaku.bili", "国内流量"],
  ["com.xingin.xhs", "国内流量"], ["com.sankuai.meituan", "国内流量"],
  ["me.ele", "国内流量"], ["com.autonavi.minimap", "国内流量"],
  ["com.baidu.BaiduMap", "国内流量"], ["com.baidu.searchbox", "国内流量"],
  ["com.netease.cloudmusic", "国内流量"], ["com.tencent.qqmusic", "国内流量"],
  ["com.qiyi.video", "国内流量"], ["com.tencent.qqlive", "国内流量"],
  ["com.youku.phone", "国内流量"], ["com.hunantv.imgo.activity", "国内流量"],
  ["com.unionpay", "国内流量"], ["com.icbc", "国内流量"],
  ["com.chinamworld.main", "国内流量"], ["com.android.bankabc", "国内流量"],
  ["cmb.pb", "国内流量"], ["com.yitong.mbank.psbc", "国内流量"]
];

// 平台服务（微软/苹果/海外支付等）：显式跟主代理，不掉兜底（兜底被单独钉住时也不跑偏）；
// 排在广告集之后，统计/广告子域仍先被拦
const PLATFORM_DOMAINS = [
  "microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com",
  "windows.net", "azure.com", "bing.com", "apple.com", "icloud.com", "mzstatic.com",
  "paypal.com", "stripe.com", "wise.com", "adobe.com", "amazon.com"
];

// 规则集（MetaCubeX 公开规则数据，.mrs 二进制格式，每天更新一次）
// 走 jsDelivr CDN 直连下载：不再经主代理，首次加载不依赖节点存活，
// 也避免 raw.githubusercontent.com 直连不稳（成熟脚本的通用做法）
const RULE_BASE = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
function ruleSet(path, behavior) {
  return {
    type: "http", behavior, format: "mrs",
    url: `${RULE_BASE}/${path}`,
    path: `./ruleset/${path.replace("/", "-")}`,
    interval: 86400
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

// 地区匹配预编译：国旗 / 地区代码 / 名称城市别名分开匹配，避免逐节点重复编译正则。
// 英文别名要求词边界（Niger 不误伤 Nigeria、Mali 不误伤 Somalia、America 不误伤 American Samoa）；
// 地区代码要求独立出现，CN 后不能跟数字，避免 CN2 线路误判国内。
const FLAG_TO_REGION = new Map();
const CODE_TO_REGION = new Map();
const WORD_MATCHERS = [];
REGIONS.forEach(([label, ...words], regionIndex) => {
  FLAG_TO_REGION.set(label.split(" ")[0], label);
  // 显示名本身也是匹配词（如「香港」「文莱」「斯洛伐克」节点名）
  const labelName = label.split(" ").slice(1).join(" ");
  WORD_MATCHERS.push([labelName.toLowerCase(), label, labelName.length, labelName[0].toLowerCase()]);
  for (const w of words) {
    if (/^[A-Z]{2,3}$/.test(w)) {
      if (!CODE_TO_REGION.has(w)) CODE_TO_REGION.set(w, [regionIndex, label]);
    } else if (/^[\x00-\x7F]+$/.test(w)) {
      const escaped = w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      WORD_MATCHERS.push([new RegExp(`(?<![A-Za-z])${escaped}(?![A-Za-z])`, "i"), label, w.length, w[0].toLowerCase()]);
    } else {
      WORD_MATCHERS.push([w.toLowerCase(), label, w.length, w[0].toLowerCase()]);
    }
  }
});
// 长别名优先：Papua New Guinea 不被 Guinea 抢、内蒙古不被蒙古抢、南苏丹不被苏丹抢
WORD_MATCHERS.sort((a, b) => b[2] - a[2]);

const REGION_CACHE = new Map();
function regionOf(name) {
  if (REGION_CACHE.has(name)) return REGION_CACHE.get(name);
  const result = regionOfUncached(name);
  REGION_CACHE.set(name, result);
  return result;
}
function regionOfUncached(name) {
  // 只有国旗表情、没有国家文字的节点名（如「🇰🇷 01 | 1x」）也要认
  let flagHit = null;
  for (const [flag, label] of FLAG_TO_REGION) {
    const idx = name.indexOf(flag);
    if (idx >= 0 && (!flagHit || idx < flagHit[0])) flagHit = [idx, label];
  }
  // 国旗只作兜底：文字地区名与国旗冲突时以文字为准（双线/入口落地名防归错）
  // 地区/机场代码：大写可独立出现；小写须贴分隔符或数字（如 hk-01、jp_tokyo），
  // 避免把英文单词 in/us/it/no 误判成国家代码
  let codeHit = null;
  const tokenRe = /(?<![A-Za-z])([A-Za-z]{2,3})(?![A-Za-z])/g;
  let m;
  while ((m = tokenRe.exec(name)) !== null) {
    const token = m[1];
    const hit = CODE_TO_REGION.get(token.toUpperCase());
    if (!hit) continue;
    if (token !== token.toUpperCase()) {
      const before = name[m.index - 1] || "";
      const after = name[m.index + token.length] || "";
      const common = ["in","us","it","be","at","is","am","do","me","so","to","no","or","an","as","by","go","he","if","my","of","oh","on","up","we"];
      if (common.includes(token.toLowerCase()) &&
          !/[-_/|[\]()（）·:]/.test(before) && !/[-_/|[\]()（）·:0-9]/.test(after)) continue;
    }
    if (token.toUpperCase() === "CN" && /[0-9]/.test(name[m.index + token.length] || "")) continue;
    if (!codeHit) codeHit = hit; // 代码按名字中先出现者为准
  }
  // 名称/城市别名按地区表顺序命中；具体名称在表内排在泛称之前
  let wordHit = null;
  const lower = name.toLowerCase();
  const hasAscii = /[A-Za-z]/.test(name);
  for (const [matcher, label, , firstChar] of WORD_MATCHERS) {
    if (firstChar && !lower.includes(firstChar)) continue;
    if (matcher instanceof RegExp && !hasAscii) continue;
    const ok = matcher instanceof RegExp ? matcher.test(name) : lower.includes(matcher);
    if (ok) { wordHit = label; break; }
  }
  // 代码与名称冲突时以名称为准（如「JP-香港专线」是香港节点、CN2-香港不算国内）；
  // 但名称只命中中国大陆泛称而代码指向港澳台时，港澳台优先
  if (wordHit && codeHit && wordHit !== codeHit[1]) {
    if (wordHit === CN_REGION && ["🇭🇰 香港", "🇹🇼 台湾", "🇲🇴 澳门"].includes(codeHit[1])) return codeHit[1];
    return wordHit;
  }
  return wordHit || (codeHit && codeHit[1]) || (flagHit && flagHit[1]) || OTHER_REGION;
}


// 倍率解析：0.5x / 1x / 2倍 / 倍率2 / x2；没标注按 1 倍
function multiplierOf(name) {
  let m = name.match(/倍率\s*[:：]?\s*(\d+(?:\.\d+)?)/);
  if (!m) m = name.match(/(?:^|[\s|\-_/[(（·])[x×](\d+(?:\.\d+)?)(?![\d.a-zA-Z])/i);
  if (!m) m = name.match(/(?:^|[\s|\-_/[(（·\u4e00-\u9fff])(\d+(?:\.\d+)?)\s*(?:x|倍(?!速))(?![a-z])/i);
  const v = m ? parseFloat(m[1]) : 1;
  return Number.isFinite(v) && v > 0 ? v : 1;
}

function smartGroup(name, members, extra) {
  return Object.assign({
    name, type: "smart", proxies: members, hidden: true,
    url: TEST_URL, interval: 900, tolerance: 80, lazy: true,
    timeout: 5000, "max-failed-times": 3, "expected-status": 204,
    "policy-priority": "专线|IPLC|IEPL|极速|稳定:1.5;试用:0.5"
  }, extra || {});
}

function selectGroup(name, members, icon, test) {
  const g = { name, type: "select", proxies: members, icon };
  // 只留测速地址供手动测速，不设 interval：select 组设了 interval 会周期性
  // 健康检查全部成员，几十个子组叠加耗电耗流量；自动选优只在地区池里做
  if (test) g.url = test;
  return g;
}


// 节点字段类型归一化：有些订阅把 port/udp/tls 写成字符串，0.9.7 起会逐个报告类型错误
const NODE_BOOL_FIELDS = ["udp", "tls", "skip-cert-verify", "tfo", "mptcp",
  "udp-over-tcp", "fast-open", "reuse", "insecure"];
const NODE_NUM_FIELDS = ["alterId", "routing-mark", "heartbeat-interval"];
function normalizeNode(node) {
  const walk = value => {
    if (Array.isArray(value)) { value.forEach(walk); return; }
    if (!value || typeof value !== "object") return;
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string" && NODE_BOOL_FIELDS.includes(k)) {
        const t = v.trim().toLowerCase();
        if (t === "true") value[k] = true;
        else if (t === "false") value[k] = false;
      } else if (typeof v === "string" && NODE_NUM_FIELDS.includes(k) &&
                 v.trim() !== "" && Number.isFinite(Number(v))) {
        value[k] = Number(v);
      } else {
        walk(v);
      }
    }
  };
  walk(node);
  node.port = Number(node.port);
  if (node.server != null) node.server = String(node.server).trim();
  if (node.type != null) node.type = String(node.type).trim().toLowerCase();
  return node;
}

function main(params) {
  if (!params || !Array.isArray(params.proxies) || params.proxies.length === 0) {
    throw new Error("H°21: 订阅里没有可用节点（需要平铺 proxies 格式）");
  }

  // 清理节点：屏蔽垃圾节点（信息行/广告/失效/无效占位/完全重复）、重名加序号、剔除不支持字段
  const dropFields = ["tun", "external-ui", "external-ui-url"];
  // 节点名撞组名/保留名会让配置引用歧义甚至加载失败，撞了就加后缀
  const RESERVED_NAMES = new Set(["DIRECT", "REJECT", "GLOBAL", "PASS", "COMPATIBLE",
    "主代理", "静态", "国内流量", "AI", "谷歌", "兜底",
    "YouTube", "Netflix", "TikTok", "Spotify", "E-Hentai", "Telegram", "Meta",
    "X", "Discord", "GitHub", "Microsoft", "Apple", "Steam",
    "PayPal", "自动选择",
    "家宽节点", "家宽自动", "低倍率节点", "高倍率节点", "低倍率自动", "高倍率自动", OTHER_REGION,
    ...REGIONS.map(r => r[0])]);
  const seen = new Map();
  const seenExact = new Set();
  const nodes = [];
  for (const raw of params.proxies) {
    if (!raw || isJunkNode(raw)) continue;
    // 完全重复（整节点内容相同）只留一个；同名同址但凭证不同是不同节点，不误杀
    const stable = v => Array.isArray(v) ? v.map(stable)
      : (v && typeof v === "object")
        ? Object.fromEntries(Object.keys(v).sort().map(k => [k, stable(v[k])])) : v;
    const exactKey = JSON.stringify(stable(raw));
    if (seenExact.has(exactKey)) continue;
    seenExact.add(exactKey);
    const node = normalizeNode(Object.assign({}, raw));
    for (const f of dropFields) delete node[f];
    let name = String(node.name).replace(/[\u200b-\u200f\ufeff\u00ad]/g, "").trim(); // 剥零宽字符，防打断地区/倍率识别
    if (RESERVED_NAMES.has(name)) name = `${name} 节点`;
    if (seen.has(name)) {
      let i = (seen.get(name) || 1) + 1;
      while (seen.has(`${name} #${i}`)) i++;
      seen.set(name, i);
      name = `${name} #${i}`;
    }
    seen.set(name, seen.get(name) || 1);
    node.name = name;
    nodes.push(node);
  }
  if (nodes.length === 0) throw new Error("H°21: 过滤后没有可用节点");
  // dialer-proxy 指向已被过滤/改名的节点会让配置加载失败，失效引用直接去掉
  const nodeNames = new Set(nodes.map(n => n.name));
  for (const n of nodes) {
    if (n["dialer-proxy"] && !nodeNames.has(n["dialer-proxy"])) delete n["dialer-proxy"];
  }

  // 按地区归组
  const byRegion = new Map();
  for (const node of nodes) {
    const r = regionOf(node.name);
    if (!byRegion.has(r)) byRegion.set(r, []);
    byRegion.get(r).push(node.name);
  }
  // 主代理默认第一项不能取决于订阅第一个节点：常用地区优先，中国大陆/其他地区沉底
  const REGION_PREF = ["🇭🇰 香港", "🇹🇼 台湾", "🇯🇵 日本", "🇸🇬 新加坡", "🇺🇸 美国", "🇰🇷 韩国", "🇬🇧 英国", "🇩🇪 德国", "🇫🇷 法国", "🇨🇦 加拿大", "🇦🇺 澳大利亚"];
  const regionRank = r => {
    const i = REGION_PREF.indexOf(r);
    if (i >= 0) return i;
    if (r === CN_REGION) return 900;
    if (r === OTHER_REGION) return 999;
    return 100;
  };
  const regionNames = [...byRegion.keys()].sort((a, b) => regionRank(a) - regionRank(b));

  // 特殊节点池：高倍率 / 家宽，没有就明确标（无），不拿别的组冒充
  const pool = (label, test) => {
    const hit = nodes.filter(n => test(n.name)).map(n => n.name);
    return hit.length
      ? smartGroup(label, hit)
      : smartGroup(`${label}（无）`, ["REJECT"]);
  };
  // 高倍率：可见策略组（第一项自动选最快，也可手动选具体高倍节点），无节点标（无）
  const premiumNodes = nodes.filter(n => multiplierOf(n.name) > 1 || (/高倍/.test(n.name) && multiplierOf(n.name) >= 1)).map(n => n.name);
  const premiumAutoName = "高倍率自动";
  const premiumAuto = smartGroup(premiumAutoName, premiumNodes.length ? premiumNodes : ["REJECT"]);
  // 低倍率：可见策略组（第一项自动选最快，也可手动选具体低倍节点），无节点标（无）
  const lowNodes = nodes.filter(n => multiplierOf(n.name) < 1 || (/低倍/.test(n.name) && multiplierOf(n.name) <= 1)).map(n => n.name);
  const lowAutoName = "低倍率自动";
  const lowAuto = smartGroup(lowAutoName, lowNodes.length ? lowNodes : ["REJECT"]);
  const isResidential = n => /家宽|住宅|家庭宽带|residential|(?<![A-Za-z])ISP(?![A-Za-z])/i.test(n);
  const residentialNodes = nodes.filter(n => isResidential(n.name)).map(n => n.name);
  const residentialAutoName = "家宽自动";

  const groups = [];
  // 地区组（隐藏，内部自动选最快）
  for (const r of regionNames) {
    // 地区池自动选优排除高倍率节点（仍可在高倍率组/静态手动选），防自动选到贵节点烧流量；
    // 该地区全是高倍率时保留全部，不留空池
    const all = byRegion.get(r);
    const cheap = all.filter(n => multiplierOf(n) <= 1);
    groups.push(smartGroup(r, cheap.length ? cheap : all));
  }
  if (premiumNodes.length) groups.push(premiumAuto);
  if (lowNodes.length) groups.push(lowAuto);
  if (residentialNodes.length) groups.push(smartGroup(residentialAutoName, residentialNodes));
  // 自动选择（隐藏池）：海外非高倍节点里自动选最快，作为主代理/服务组的可选项；
  // 手动选了它才生效，不覆盖用户选的地区
  const autoPool = nodes.filter(n => regionOf(n.name) !== CN_REGION && multiplierOf(n.name) <= 1).map(n => n.name);
  groups.push(smartGroup("自动选择", autoPool.length ? autoPool : nodes.map(n => n.name)));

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

  // 家宽/倍率隐藏池：有节点才进成员，无节点不显示、不拿 REJECT 占位；
  // 「静态」进成员末尾，用户可手动钉具体节点（默认链不变）
  const poolMembers = [
    "自动选择",
    ...(residentialNodes.length ? ["家宽节点"] : []),
    ...(lowNodes.length ? ["低倍率节点"] : []),
    ...(premiumNodes.length ? ["高倍率节点"] : []),
    "静态"
  ];
  const mainMembers = [...regionNames, ...poolMembers];
  const appMembers = ["主代理", ...regionNames, ...poolMembers];

  groups.push(selectGroup("主代理", mainMembers, ICONS.proxy, TEST_URL));
  groups.push(selectGroup("静态", nodes.map(n => n.name), ICONS.static, TEST_URL));
  groups.push(selectGroup("国内流量", domesticMembers, ICONS.cn, "https://www.baidu.com/"));
  // 服务组：默认第一项是该服务适合的地区（按偏好顺序取订阅里第一个有的，
  // 都没有才跟主代理），不再全默认主代理。默认项是地区池（smart/url-test），
  // 池内自动选最快、节点不通自动切换；手动改过的选择照样生效。
  // AI 避开香港（ChatGPT/Claude 不支持港区），TikTok 避开香港（SIM/地区限制）
  const HK = "🇭🇰 香港", TW = "🇹🇼 台湾", JP = "🇯🇵 日本", SG = "🇸🇬 新加坡",
        US = "🇺🇸 美国", KR = "🇰🇷 韩国", GB = "🇬🇧 英国", DE = "🇩🇪 德国";
  const SERVICE_GROUPS = [
    [GOOGLE.name, GOOGLE.icon, GOOGLE.test, [JP, US, TW, HK, SG]],
    ["AI", ICONS.ai, "https://chatgpt.com/", [US, JP, SG, TW, KR, GB, DE]],
    ["YouTube", ICONS.youtube, "https://www.youtube.com/", [HK, TW, JP, SG, US]],
    ["Netflix", ICONS.netflix, "https://www.netflix.com/", [TW, HK, JP, SG, US]],
    ["TikTok", ICONS.tiktok, "https://www.tiktok.com/", [JP, KR, TW, SG, US]],
    ["Spotify", ICONS.spotify, "https://open.spotify.com/", [HK, TW, JP, SG, US]],
    ["E-Hentai", ICONS.ehentai, "https://e-hentai.org/", [JP, TW, HK, SG]],
    ["Telegram", ICONS.telegram, "https://api.telegram.org/", [SG, HK, JP, TW]],
    ["Meta", ICONS.meta, "https://www.facebook.com/", [TW, HK, JP, SG, US]],
    ["X", ICONS.x, "https://x.com/", [JP, TW, HK, SG, US]],
    ["Discord", ICONS.discord, "https://discord.com/", [HK, JP, SG, TW]],
    ["GitHub", ICONS.github, "https://api.github.com/", [HK, JP, SG, TW, US]],
    ["Microsoft", ICONS.microsoft, "https://www.microsoft.com/", [HK, TW, JP, SG]],
    ["Apple", ICONS.apple, "https://www.apple.com/", [HK, TW, JP, SG, US]],
    ["Steam", ICONS.steam, "https://store.steampowered.com/", [HK, TW, JP, SG]],
    ["PayPal", ICONS.paypal, "https://www.paypal.com/", [US, HK, SG, JP]]
  ];
  for (const [name, icon, test, pref] of SERVICE_GROUPS) {
    const def = pref.find(r => regionNames.includes(r));
    const members = def
      ? [def, "主代理", ...regionNames.filter(r => r !== def), ...poolMembers]
      : appMembers;
    groups.push(selectGroup(name, members, icon, test));
  }
  // 倍率/家宽可见组：有对应节点才显示（无节点不占位、不拿 REJECT 冒充），
  // 第一项自动选最快，也可手动选具体节点
  if (lowNodes.length) groups.push(selectGroup("低倍率节点", [lowAutoName, ...lowNodes], ICONS.low, TEST_URL));
  if (premiumNodes.length) groups.push(selectGroup("高倍率节点", [premiumAutoName, ...premiumNodes], ICONS.premium, TEST_URL));
  if (residentialNodes.length) groups.push(selectGroup("家宽节点", [residentialAutoName, ...residentialNodes], ICONS.home, TEST_URL));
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
    // 广告拦截前置（私有/银行之后）：国内与应用内广告域名不再被后面的直连/应用规则放行
    "RULE-SET,ads,REJECT",
    // 国内域名前置：国内流量占大头，先命中直连，不再逐条扫几百条海外规则/进程规则；
    // 苹果/微软/游戏的国内 CDN 同样直连，不绕海外出口
    // 谷歌 .cn 域名不能被下面 cn 直连截走，Play 在国内环境爱走 .cn
    "DOMAIN-SUFFIX,google.cn,谷歌",
    "DOMAIN-SUFFIX,googleapis.cn,谷歌",
    "DOMAIN-SUFFIX,gstatic.cn,谷歌",
    "DOMAIN-SUFFIX,cn,国内流量",
    "RULE-SET,cn-site,国内流量",
    "RULE-SET,apple-cn,国内流量",
    "RULE-SET,microsoft-cn,国内流量",
    "RULE-SET,games-cn,国内流量"
    // 不拦截 QUIC：全局模式 Play 下载走 QUIC(UDP/443) 经 HY2 节点很快；规则模式
    // 若全局 REJECT UDP/443，进程规则未覆盖的下载进程/UDP 进程识别未命中时
    // 就回退 TCP，高延迟节点 TCP 窗口受限、下载远慢于全局。谷歌域名已统一
    // 归「谷歌」组、fake-ip 按域名路由，QUIC 流量与全局同节点同出口；
    // 出口分散才是之前转圈的根因，已由统一出口+进程规则解决，无需再拦 QUIC
  ];
  for (const svc of AI_SERVICES) {
    for (const d of svc.domains) rules.push(`DOMAIN-SUFFIX,${d},AI`);
  }
  const STREAMING_GROUP = { "YouTube": "YouTube", "Netflix": "Netflix", "TikTok": "TikTok",
    "Spotify": "Spotify", "E-Hentai": "E-Hentai" };
  for (const svc of STREAMING_SERVICES) {
    const grp = STREAMING_GROUP[svc.name] || "主代理"; // 无流媒体总组：Disney+/Twitch/其他流媒体跟主代理
    for (const d of svc.domains) rules.push(`DOMAIN-SUFFIX,${d},${grp}`);
  }
  const SOCIAL_GROUP = { "Telegram": "Telegram", "X": "X", "Discord": "Discord",
    "Instagram": "Meta", "Facebook": "Meta", "WhatsApp": "Meta" };
  for (const svc of SOCIAL_SERVICES) {
    const grp = SOCIAL_GROUP[svc.name] || "主代理"; // 无社交总组：Reddit/Line/Signal 等跟主代理
    for (const d of svc.domains) rules.push(`DOMAIN-SUFFIX,${d},${grp}`);
  }
  // 谷歌显式规则在 Gemini/YouTube 等具体子域之后、广告规则集之前
  for (const d of GOOGLE.domains) rules.push(`DOMAIN-SUFFIX,${d},${GOOGLE.name}`);
  // 进程规则在广告集之后：应用内广告域名先拦，其余（含裸 IP/UDP）按进程统一出口；
  // find-process-mode=strict 才生效
  for (const [pkg, grp] of PROCESS_RULES) rules.push(`PROCESS-NAME,${pkg},${grp}`);
  for (const app of APPS) {
    for (const d of app.domains) {
      // 无游戏/开发总组：Steam/GitHub 单独成组，其余游戏/开发域名跟主代理
      const grp = app.name === "游戏域名"
        ? (/steam|valvesoftware/.test(d) ? "Steam" : "主代理")
        : (/^github/.test(d) ? "GitHub" : "主代理");
      rules.push(`DOMAIN-SUFFIX,${d},${grp}`);
    }
  }
  const PLATFORM_GROUP = d =>
    /^(microsoft|office|outlook|live|windows|azure|bing)/.test(d) ? "Microsoft"
    : /^(apple|icloud|mzstatic)/.test(d) ? "Apple"
    : /^(paypal|stripe|wise)/.test(d) ? "PayPal" : "主代理";
  for (const d of PLATFORM_DOMAINS) rules.push(`DOMAIN-SUFFIX,${d},${PLATFORM_GROUP(d)}`);
  rules.push(
    // 域名规则集补漏（应用域名表之外的同类服务），!cn 集不含国内服务
    "RULE-SET,ai-site,AI",
    "RULE-SET,youtube-site,YouTube",
    "RULE-SET,netflix-site,Netflix",
    // 直连 IP 流量（表情包/媒体/通话不走域名）：按 IP 段归组，不掉兜底
    "RULE-SET,telegram-ip,Telegram,no-resolve",
    "RULE-SET,facebook-ip,Meta,no-resolve",
    "RULE-SET,twitter-ip,X,no-resolve",
    "RULE-SET,netflix-ip,Netflix,no-resolve",
    "RULE-SET,google-ip,谷歌,no-resolve",
    "RULE-SET,cn-ip,国内流量,no-resolve",
    // 娱乐/开发大类集已砍：显式域名+noncn 已覆盖，少两个大集省内存/首次加载
    "RULE-SET,noncn-site,兜底", // 已知海外域名也归兜底，手动钉兜底才真生效（默认兜底跟主代理）
    "MATCH,兜底",
    // 选中节点不支持 UDP 时内核会继续往后匹配，默认直连会泄漏；明确拒绝
    "NETWORK,UDP,REJECT"
  );

  // 顶层只保留脚本生成的键：订阅自带未知/类型错误字段不再透传（0.9.7 会逐个报告）
  const out = {
    mode: "rule",
    "log-level": "warning", // info 每连接打日志，下载时持续 CPU/IO
    ipv6: false, // 与 dns.ipv6 一致，防 v6 裸 IP 落兜底/节点无 v6 出口回退延迟
    "unified-delay": true,
    "tcp-concurrent": true,
    "keep-alive-interval": 30, // 移动网络 NAT UDP 映射常 30-60s 过期
    "find-process-mode": "strict",
    profile: { "store-selected": true, "store-fake-ip": true },
    // Play 商店国内域名重定向到国际域名，解决下载转圈（思路源于公开脚本的同类做法）
    hosts: {
      "services.googleapis.cn": "services.googleapis.com",
      "dns.google": ["8.8.8.8", "8.8.4.4"],
      "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
      "doh.pub": ["1.12.12.12", "120.53.53.53"],
      // 屏蔽哔哩哔哩 PCDN 节点，防视频流量被引到家宽 PCDN 卡顿
      "+.mcdn.bilivideo.com": ["0.0.0.0"],
      "+.mcdn.bilivideo.cn": ["0.0.0.0"],
      "+.edge.mountaintoys.cn": ["0.0.0.0"]
    },
    proxies: nodes,
    "proxy-groups": groups,
    "rule-providers": {
      "private-site": ruleSet("geosite/private.mrs", "domain"),
      "private-ip": ruleSet("geoip/private.mrs", "ipcidr"),
      "ads": ruleSet("geosite/category-ads-all.mrs", "domain"),
      "ai-site": ruleSet("geosite/category-ai-!cn.mrs", "domain"),
      "youtube-site": ruleSet("geosite/youtube.mrs", "domain"),
      "telegram-ip": ruleSet("geoip/telegram.mrs", "ipcidr"),
      "facebook-ip": ruleSet("geoip/facebook.mrs", "ipcidr"),
      "twitter-ip": ruleSet("geoip/twitter.mrs", "ipcidr"),
      "netflix-site": ruleSet("geosite/netflix.mrs", "domain"),
      "netflix-ip": ruleSet("geoip/netflix.mrs", "ipcidr"),
      "google-ip": ruleSet("geoip/google.mrs", "ipcidr"),
      "cn-site": ruleSet("geosite/cn.mrs", "domain"),
      "apple-cn": ruleSet("geosite/apple@cn.mrs", "domain"),
      "microsoft-cn": ruleSet("geosite/microsoft@cn.mrs", "domain"),
      "games-cn": ruleSet("geosite/category-games@cn.mrs", "domain"),
      "cn-ip": ruleSet("geoip/cn.mrs", "ipcidr"),
      "noncn-site": ruleSet("geosite/geolocation-!cn.mrs", "domain")
    },
    rules,
    dns: {
      enable: true,
      // 不回答 AAAA：fake-ip 下再给 IPv6 地址，应用优先连 v6、节点多为 v4 出口，
      // 表现为延迟正常但下载转圈；顶层 ipv6 保持 true 不影响节点本身
      ipv6: false,
      "enhanced-mode": "fake-ip",
      "cache-algorithm": "arc",
      "use-hosts": true,
      "use-system-hosts": true,
      "fake-ip-range": "198.18.0.1/16",
      "fake-ip-filter": ["rule-set:cn-site", "rule-set:private-site", "+.mtalk.google.com", "+.fcm.googleapis.com", "*.lan", "*.local", "*.home.arpa", "+.in-addr.arpa", "+.ip6.arpa",
        "+.msftconnecttest.com", "+.msftncsi.com", "captive.apple.com", "+.ntp.org",
        "time.apple.com", "time.windows.com", "localhost.ptlogin2.qq.com",
        // STUN 打洞/游戏联机要真 IP，fake-ip 会让 NAT 探测失效
        "+.stun.*.*", "+.stun.*.*.*", "+.srv.nintendo.net", "+.stun.playstation.net",
        "+.battlenet.com.cn",
        ...FINANCE_DOMAINS.map(d => "+." + d)],
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      // 海外域名直接经主代理用海外 DoH 解析：不再国内 DoH+fallback 竞速等 geoip 判定，
      // 解析一步到位且不拿国内缓存 IP（这是与快脚本的主要差距之一）
      nameserver: ["https://dns.google/dns-query#主代理", "https://cloudflare-dns.com/dns-query#主代理"],
      "proxy-server-nameserver": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT", "223.5.5.5"],
      "direct-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
      "direct-nameserver-follow-policy": true,
      "nameserver-policy": {
        // 国内域名（cn 规则集全量，含 .com 国内站）用国内 DNS 解析拿就近 CDN 真 IP；
        // 否则 fake-ip-filter 给真 IP 却由海外 DoH 解析，拿到海外 CDN 地址直连又慢又绕
        "rule-set:cn-site": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
        "+.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
        // 银行/支付 .com 域名也用国内解析拿真 IP，不让 fallback 海外解析给境外 CDN 地址
        ...Object.fromEntries(FINANCE_DOMAINS.map(d =>
          ["+." + d, ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]])),
        // FCM 推送真 IP 经「谷歌」组同出口解析，长连接出口与谷歌组一致
        "+.mtalk.google.com": ["https://dns.google/dns-query#谷歌", "https://cloudflare-dns.com/dns-query#谷歌"],
        "+.fcm.googleapis.com": ["https://dns.google/dns-query#谷歌", "https://cloudflare-dns.com/dns-query#谷歌"],
        "rule-set:private-site": ["system"]
      }
    }
    // 不开 sniffer：fake-ip 已知域名，嗅探 TLS/QUIC 握手只加延迟甚至误判回退 TCP；
    // 纯 IP 流量靠 IP 规则集+进程规则归组（快脚本同样不开嗅探）
  };

  // 保留订阅的私有节点 DNS/hosts：有些机场节点域名只能用其私有 DNS 解析，
  // 全量覆写丢掉后节点会全挂。只保留与节点服务器域名匹配的条目，
  // 绝不让订阅的 nameserver 覆盖海外 DoH 分工
  const origDns = (params && params.dns) || {};
  const nodeServers = nodes.map(n => String(n.server || "").toLowerCase())
    .filter(x => x && !/^[0-9.]+$/.test(x) && !x.includes(":"));
  const matchNode = key => {
    const k = String(key).replace(/^\+\./, "").toLowerCase();
    return nodeServers.some(sv => sv === k || sv.endsWith("." + k) || k.endsWith("." + sv));
  };
  const privPolicy = {};
  for (const src of [origDns["nameserver-policy"], origDns["proxy-server-nameserver-policy"]]) {
    if (!src || typeof src !== "object") continue;
    for (const [k, v] of Object.entries(src)) if (matchNode(k)) privPolicy[k] = v;
  }
  if (Object.keys(privPolicy).length) out.dns["proxy-server-nameserver-policy"] = privPolicy;
  const PUBLIC_DNS = /223\.5\.5\.5|119\.29\.29\.29|114\.114|8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|alidns|doh\.pub|dns\.google|cloudflare|quad9|opendns|adguard/i;
  const origProxyDns = origDns["proxy-server-nameserver"];
  if (Array.isArray(origProxyDns) && origProxyDns.some(x => !PUBLIC_DNS.test(String(x)))) {
    out.dns["proxy-server-nameserver"] = origProxyDns;
  }
  if (params.hosts && typeof params.hosts === "object") {
    for (const [k, v] of Object.entries(params.hosts)) {
      if (matchNode(k) && !(k in out.hosts)) out.hosts[k] = v;
    }
  }
  return out;
}

if (typeof module !== "undefined") module.exports = main;
