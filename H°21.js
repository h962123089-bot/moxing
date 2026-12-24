// H°21 — Concord 内核订阅覆写脚本（重写版）
// 原创实现。分组：主代理/静态/国内流量 + 谷歌/AI/YouTube/Netflix/TikTok/Spotify/
// E-Hentai/Telegram/Meta/X/Discord/GitHub/Microsoft/Apple/Steam/PayPal/兜底，
// 低倍率/高倍率/家宽有节点才显示。非 AI 组默认选最快（全地区自动池），
// 最快池几乎全不行才切地区容灾；谷歌组例外，默认地区容灾（日→新→韩→美，
// 商店下载对出口漂移敏感，最快池跨地区换节点会让 Play 商店更新失败，
// 「谷歌·最快」保留在组内第二项可手动选）；AI 组默认美国手动选。
// 地区组第一项自动池（Concord smart 智能选优），也可手动钉节点；
// 手动选择永远最外层，不被自动选优覆盖。国内流量默认直连，可切国内节点（免流）。
// 垃圾节点屏蔽、247 地区识别、银行真 IP 直连、TG 裸 IP 前置、谷歌统一出口。
// 用法：在支持 JS 覆写的客户端填入本脚本链接，刷新订阅即可。
//
// 【内核版本要求】脚本不检测版本，但以下配置语法需要足够新的 mihomo：
//   - fake-ip-filter 里的 "rule-set:xxx"  → 要求最高，需较新内核（老内核直接解析失败）
//   - nameserver-policy 里的 "rule-set:xxx" → 同样需较新内核
//   - empty-fallback                       → 约 v1.19+
//   - direct-nameserver / direct-nameserver-follow-policy → 约 v1.19+
//   - providers 的 mrs 规则集               → v1.18+
//   - tcp-concurrent / unified-delay / keep-alive-idle → 主流版本均支持
// 综合建议：mihomo v1.19 或更新的内核。若加载后报解析错误，优先怀疑上面带
// ★ 的两条 rule-set: 语法。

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
  /^(traffic|expire|expiry|used|remaining|total)\s*[:：]/i,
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
  /(tg|telegram|电报|電報|频道|頻道|群组|群組)\s*[:：]?\s*@[\w]{3,}/i,
  /^\s*流量\s*[:：]/, /^\s*[【\[][^】\]]*(节点|節點|专线|專線|线路|線路|地区|地區)[】\]]\s*$/,
  // 分隔行/分区标题：-----VIP CN-国内免流区-----、===香港节点===、***专线区***
  /^\s*[-=_~*#+]{2,}.*[-=_~*#+]{2,}\s*$/,
  /^\s*[-=_~*]{3,}\s*\S/, /\S\s*[-=_~*]{3,}\s*$/,
  /(免流区|专区|專區|分区|分區|分组|分組|节点区|節點區|线路区|線路區)\s*[-=_~*]*$/,
  // VIP 分隔/标题行：【VIP】、-----VIP-----、VIP专区、VIP CN-国内免流区 等
  // 正常 VIP 节点保留，如「VIP」「香港 VIP 01」「VIP专线-日本01」「[VIP] 新加坡 02」
  /^\s*(?:[-=_~*#+【\[(（]+\s*vip\s*[-=_~*#+】\])）]+|vip\s*(?:专区|專區|免流区|分区|分區|节点区|節點區|线路区|線路區|专线区|專線區|用户区|用戶區|会员区|會員區|节点|節點|线路|線路|专线|專線|会员|會員|用户|用戶|套餐|区|區))\s*$/i,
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

const JUNK_SERVERS = ["example.com", "example.org", "your-server", "your_server",
  "127.0.0.1", "0.0.0.0", "::1", "localhost"];

const PROCESS_RULES = [
  // AI 子组
  ["com.openai.chatgpt", "ChatGPT"], ["com.anthropic.claude", "Claude"],
  ["com.google.android.apps.bard", "Gemini"], ["ai.x.grok", "Grok"],
  ["com.microsoft.copilot", "Copilot"], ["ai.perplexity.app.android", "Perplexity"],
  ["com.facebook.stella", "Muse"],
  // 流媒体服务组（无总组，无专属组的跟主代理）
  ["com.google.android.youtube", "YouTube"], ["com.netflix.mediaclient", "Netflix"],
  ["com.zhiliaoapp.musically", "TikTok"], ["com.ss.android.ugc.trill", "TikTok"],
  ["com.spotify.music", "Spotify"], ["com.disney.disneyplus", "主代理"],
  ["tv.twitch.android.app", "主代理"],
  ["com.amazon.avod.thirdpartyclient", "主代理"], ["com.hulu.plus", "主代理"],
  ["com.crunchyroll.crunchyroid", "主代理"],
  // 社交服务组（含通话/语音的裸 IP UDP；无总组，无专属组的跟主代理）
  ["org.telegram.messenger", "Telegram"], ["org.telegram.messenger.web", "Telegram"],
  ["org.telegram.messenger.beta", "Telegram"], ["org.thunderdog.challegram", "Telegram"],
  ["tw.nekomimi.nekogram", "Telegram"], ["xyz.nextalone.nagram", "Telegram"],
  ["org.telegram.plus", "Telegram"], ["it.owlgram.android", "Telegram"],
  ["com.iMe.android", "Telegram"], ["org.forkgram.messenger", "Telegram"],
  ["it.octogram.android", "Telegram"], ["com.exteragram.messenger", "Telegram"], ["com.twitter.android", "X"],
  ["com.discord", "Discord"], ["com.instagram.android", "Meta"],
  ["com.instagram.barcelona", "Meta"], ["com.facebook.katana", "Meta"],
  ["com.facebook.lite", "Meta"], ["com.facebook.orca", "Meta"],
  ["com.whatsapp", "Meta"], ["com.whatsapp.w4b", "Meta"],
  ["com.reddit.frontpage", "主代理"], ["com.snapchat.android", "主代理"],
  ["com.pinterest", "主代理"], ["com.linkedin.android", "主代理"],
  ["org.thoughtcrime.securesms", "主代理"], ["jp.naver.line.android", "主代理"],
  // 游戏 / 开发（无总组，只有 Steam/GitHub 专属组）
  ["com.valvesoftware.android.steam.community", "Steam"], ["com.github.android", "GitHub"],
  // 谷歌全家桶（商店/服务框架进程已在规则前部显式前置，此处不重复）
  ["com.google.android.gm", "谷歌"],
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

// ================= H°21 重写版核心 =================
// 架构：服务注册表单一数据源（组/域名/进程/规则集/默认地区同表），
// 节点管线（深拷贝→类型归一化→协议校验→去重→改名→元数据），
// 规则编译分阶段（私有/TG裸IP/系统/银行/广告/国内/IP集/显式域名/域名集/进程/兜底）。
// 进程规则后置：域名/IP 已命中的连接不触发进程查询（strict 延迟查询），
// 只有未知域名/裸 IP 才查进程归组，这是与旧版最大的速度差之一。
const CORE = "concord"; // concord | mihomo
const SMART = true; // 一键降级开关：改 false 后所有自动池退回 url-test（内核不支持 smart 时用）
const ICON_BASE = "https://fastly.jsdelivr.net/gh/h962123089-bot/moxing@5b80f7ad0730640eb3bffb667f05bc72639fc6a9/icons";
const icon = n => `${ICON_BASE}/${n}.svg?v=14`;
const ICONS = { proxy: icon("proxy"), static: icon("static"), cn: icon("cn"),
  ai: icon("ai"), chatgpt: icon("chatgpt"), claude: icon("claude"),
  copilot: icon("copilot"), grok: icon("grok"), perplexity: icon("perplexity"), gemini: icon("gemini"), muse: icon("muse"),
  final: icon("final"), google: icon("google"),
  youtube: icon("youtube"), netflix: icon("netflix"), tiktok: icon("tiktok"),
  spotify: icon("spotify"), emby: icon("emby"), ehentai: icon("ehentai"), telegram: icon("telegram"),
  meta: icon("meta"), x: icon("x"), discord: icon("discord"), github: icon("github"),
  microsoft: icon("microsoft"), apple: icon("apple"), steam: icon("steam"),
  paypal: icon("paypal"), low: icon("low"), premium: icon("premium"), home: icon("home") };
const TEST_URL = "https://www.apple.com/library/test/success.html";
const HK = "🇭🇰 香港", TW = "🇹🇼 台湾", JP = "🇯🇵 日本", SG = "🇸🇬 新加坡",
      US = "🇺🇸 美国", KR = "🇰🇷 韩国", GB = "🇬🇧 英国", DE = "🇩🇪 德国";
// 服务注册表：[组名, 图标, 测速, 默认地区偏好, 域名规则集, IP规则集]
const SERVICES = [
  ["谷歌", ICONS.google, "https://www.google.com/", [JP, SG, KR, US], "google-site", "google-ip"],
  ["ChatGPT", ICONS.chatgpt, "https://chatgpt.com/", [US, JP, SG, KR], null, null],
  ["Claude", ICONS.claude, "https://claude.ai/", [US, JP, SG, KR], null, null],
  ["Gemini", ICONS.gemini, "https://gemini.google.com/", [US, JP, SG, KR], null, null],
  ["Grok", ICONS.grok, "https://grok.com/", [US, JP, SG, KR], null, null],
  ["Copilot", ICONS.copilot, "https://copilot.microsoft.com/", [US, JP, SG, KR], null, null],
  ["Perplexity", ICONS.perplexity, "https://www.perplexity.ai/", [US, JP, SG, KR], null, null],
  ["Muse", ICONS.muse, "https://muse.ai/", [US, JP, SG, KR], null, null],
  ["AI", ICONS.ai, "https://chatgpt.com/", [US, JP, SG, KR], "ai-site", null],
  ["YouTube", ICONS.youtube, "https://www.youtube.com/", [JP, SG, KR, US], "youtube-site", null],
  ["Netflix", ICONS.netflix, "https://www.netflix.com/", [JP, SG, KR, US], "netflix-site", "netflix-ip"],
  ["TikTok", ICONS.tiktok, "https://www.tiktok.com/", [JP, KR, SG, US], "tiktok-site", null],
  ["Spotify", ICONS.spotify, "https://open.spotify.com/", [JP, SG, KR, US], "spotify-site", null],
  // Emby（机场赠送影视库）：服务器域名各机场不同、不可预知，靠进程规则归组；
  // 雪山临境 Emby 屏蔽大陆与日本 IP，最快池/容灾只在港台新韩选，避开日本
  ["Emby", ICONS.emby, "https://emby.media/", [HK, TW, SG, KR], null, null],
  ["E-Hentai", ICONS.ehentai, "https://e-hentai.org/", [JP, SG, KR, US], null, null],
  ["Telegram", ICONS.telegram, "https://api.telegram.org/", [SG, JP, KR], "telegram-site", "telegram-ip"],
  ["Meta", ICONS.meta, "https://www.facebook.com/", [JP, SG, KR, US], "facebook-site", "facebook-ip"],
  ["X", ICONS.x, "https://x.com/", [JP, SG, KR, US], "twitter-site", "twitter-ip"],
  ["Discord", ICONS.discord, "https://discord.com/", [JP, SG, KR], "discord-site", null],
  ["GitHub", ICONS.github, "https://api.github.com/", [JP, SG, KR, US], "github-site", null],
  ["Microsoft", ICONS.microsoft, "https://www.microsoft.com/", [JP, SG, KR], "microsoft-site", null],
  ["Apple", ICONS.apple, "https://www.apple.com/", [JP, SG, KR, US], "apple-site", null],
  ["Steam", ICONS.steam, "https://store.steampowered.com/", [JP, SG, KR], "steam-site", null],
  ["PayPal", ICONS.paypal, "https://www.paypal.com/", [US, SG, JP], null, null]
];
const RULE_BASE = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
const ruleSet = (path, behavior) => ({
  type: "http", behavior, format: "mrs",
  url: `${RULE_BASE}/${path}`,
  path: `./ruleset/${path.replace(/[\/!@]/g, "-")}`,
  interval: 86400, "etag-support": true, proxy: "DIRECT"
});

// 自有规则库：各服务显式域名抽到仓库 rules/ 下单独维护（改域名不用改脚本），
// 公共库 29 个规则集保留兜底。格式 behavior:domain + format:text，+.域名 一行一条，
// mihomo 与 Concord 通用。说明见仓库 rules/README.md。
const OWN_BASE = "https://fastly.jsdelivr.net/gh/h962123089-bot/moxing@main/rules";
const OWN_SETS = { "ChatGPT": "chatgpt", "Claude": "claude", "Gemini": "gemini",
  "Grok": "grok", "Copilot": "copilot", "Perplexity": "perplexity", "Muse": "muse",
  "AI": "ai", "YouTube": "youtube", "谷歌": "google", "Telegram": "telegram",
  "Netflix": "netflix", "TikTok": "tiktok", "Spotify": "spotify", "Emby": "emby", "E-Hentai": "e-hentai",
  "Meta": "meta", "X": "x", "Discord": "discord", "GitHub": "github",
  "Microsoft": "microsoft", "Apple": "apple", "Steam": "steam", "PayPal": "paypal" };
const ownSet = slug => ({
  type: "http", behavior: "domain", format: "text",
  url: `${OWN_BASE}/${slug}.list`, path: `./ruleset/own-${slug}.list`,
  interval: 86400, "etag-support": true, proxy: "DIRECT"
});


// ---------- 节点管线 ----------
const BOOL_FIELDS = new Set(["udp","tls","skip-cert-verify","tfo","mptcp","udp-over-tcp","fast-open","reuse","insecure","disable-sni","reduce-rtt"]);
const NUM_FIELDS = new Set(["port","alterId","routing-mark","heartbeat-interval","mtu","up","down","hop-interval","recv-window","send-window"]);
function normalizeNode(raw) {
  const node = JSON.parse(JSON.stringify(raw));
  const walk = v => {
    if (Array.isArray(v)) return v.forEach(walk);
    if (!v || typeof v !== "object") return;
    for (const [k, val] of Object.entries(v)) {
      if (typeof val === "string" && BOOL_FIELDS.has(k)) {
        const t = val.trim().toLowerCase();
        if (t === "true") v[k] = true; else if (t === "false") v[k] = false;
      } else if (typeof val === "string" && NUM_FIELDS.has(k) && val.trim() !== "" && Number.isFinite(Number(val))) {
        v[k] = Number(val);
      } else walk(val);
    }
  };
  walk(node);
  for (const f of ["username","password","uuid","psk","auth-str","private-key","public-key","pre-shared-key","token"])
    if (node[f] !== undefined && node[f] !== null && typeof node[f] !== "string") node[f] = String(node[f]);
  if (node.auth_str !== undefined && node["auth-str"] === undefined) node["auth-str"] = node.auth_str;
  delete node.auth_str;
  node.name = String(node.name || "").replace(/[\u200b-\u200f\ufeff\u00ad]/g, "").replace(/\s+/g, " ").trim();
  node.type = String(node.type || "").trim().toLowerCase();
  node.server = String(node.server || "").trim();
  node.port = Number(node.port);
  // Hysteria 端口跳跃只写 ports（"20000-30000" / "443,8443"）不写 port 的
  // 节点是合法写法，取第一个端口补 port，否则会被端口校验误删
  if (Array.isArray(node.ports)) node.ports = node.ports.join(",");
  if ((!Number.isInteger(node.port) || node.port < 1 || node.port > 65535) && node.ports != null) {
    const pm = String(node.ports).match(/\d+/);
    if (pm) node.port = Number(pm[0]);
  }
  for (const f of ["tun","external-ui","external-ui-url","mixed-port","external-controller"]) delete node[f];
  return node;
}
const REQUIRED = {
  ss: ["cipher","password"], ssr: ["cipher","password","protocol","obfs"],
  vmess: ["uuid"], vless: ["uuid"], trojan: ["password"],
  hysteria: [], hysteria2: ["password"], tuic: [],
  anytls: ["password"], snell: ["psk"], mieru: ["username", "password"],
  wireguard: ["private-key"], ssh: ["username"] // ssh 另需 password 或 private-key，下方单独校验
};
const hasVal = v => v !== undefined && v !== null && String(v).trim() !== "";
function isUsableNode(n) {
  if (!n.name || !n.type) return false;
  // 未知协议类型直接过滤：内核不认识的类型可能让整份配置被拒（Concord 严格校验）
  if (!["ss","ssr","vmess","vless","trojan","hysteria","hysteria2","tuic","anytls",
        "snell","mieru","wireguard","ssh","socks5","http"].includes(n.type)) return false;
  if (!n.server || JUNK_SERVERS.includes(n.server.toLowerCase())) return false;
  if (!Number.isInteger(n.port) || n.port < 1 || n.port > 65535) return false;
  if (!/[0-9A-Za-z\u4e00-\u9fff]/.test(n.name)) return false;
  if (JUNK_PATTERNS.some(re => re.test(n.name))) return false;
  // hysteria v1 的认证字段是 auth-str（旧写法 auth_str），REQUIRED 里留空，
  // 必须单独校验，否则「auth-str 缺失」的坏节点会被整体放行
  if (n.type === "hysteria") {
    const auth = n["auth-str"] ?? n.auth_str ?? n.password;
    if (!hasVal(auth)) return false;
  } else if (n.type === "tuic") {
    // 兼容 TUIC v4（token）与 v5（uuid + password）
    const isV5 = hasVal(n.uuid) && hasVal(n.password);
    const isV4 = hasVal(n.token);
    if (!isV5 && !isV4) return false;
  } else {
    const req = REQUIRED[n.type];
    if (req && req.some(f => !hasVal(n[f]))) return false;
  }
  if (n.type === "ssh" && !hasVal(n.password) && !hasVal(n["private-key"])) return false;
  if (n.type === "wireguard" && !n["public-key"] && !Array.isArray(n.peers)) return false;
  // REALITY 不支持 ws 传输，这类节点内核直接报错且连不上，过滤掉
  if (n["reality-opts"] && String(n.network || "").toLowerCase() === "ws") return false;
  if (n["reality-opts"] && !hasVal(n["reality-opts"]["public-key"])) return false;
  return true;
}
function udpScore(n) {
  if (n.udp === false || n.type === "http") return 0;
  if (n.udp === true) return 2;
  if (["hysteria","hysteria2","tuic","wireguard","anytls","vless","vmess","trojan"].includes(n.type)) return 2;
  return 1; // ss/socks5/snell 等未标注：可能支持，不误杀
}
const canonical = v => Array.isArray(v) ? v.map(canonical)
  : (v && typeof v === "object")
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, canonical(v[k])])) : v;

// ---------- 地区识别（首字分桶 + 长别名优先 + 缓存） ----------
const FLAG_TO_REGION = new Map(), CODE_TO_REGION = new Map(), BUCKETS = new Map();
for (const [label, ...words] of REGIONS) {
  FLAG_TO_REGION.set(label.split(" ")[0], label);
  const labelName = label.split(" ").slice(1).join(" ");
  const add = (matcher, len, first) => {
    if (!BUCKETS.has(first)) BUCKETS.set(first, []);
    BUCKETS.get(first).push([matcher, label, len]);
  };
  add(labelName.toLowerCase(), labelName.length, labelName[0].toLowerCase());
  for (const w of words) {
    if (/^[A-Z]{2,3}$/.test(w)) { if (!CODE_TO_REGION.has(w)) CODE_TO_REGION.set(w, label); }
    else if (/^[\x00-\x7F]+$/.test(w)) {
      const esc = w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      add(new RegExp(`(?<![A-Za-z])${esc}(?![A-Za-z])`, "i"), w.length, w[0].toLowerCase());
    } else add(w.toLowerCase(), w.length, w[0].toLowerCase());
  }
}
for (const b of BUCKETS.values()) b.sort((a, c) => c[2] - a[2]);
const regionCache = new Map();
function regionOf(name) {
  if (regionCache.has(name)) return regionCache.get(name);
  // 入口/前置/中转地不是出口地，落地/出口地才是：先剥掉入口段再识别，
  // 否则「广东入口-日本」「香港前置-美国落地」会被误归入口地区进错自动池
  const landing = name.match(/(?:落地|出口)\s*[-:：|/ ]*\s*([^\s|/]+)/);
  const stripped = landing ? landing[1]
    : name.replace(/[^\s|/\-]*?(?:入口|前置|中转)[^\s|/\-]*/g, " ");
  if (stripped !== name && stripped.trim()) {
    const r = regionOf(stripped.trim());
    if (r !== OTHER_REGION) { regionCache.set(name, r); return r; }
  }
  const lower = name.toLowerCase();
  let flagHit = null;
  for (const m of name.matchAll(/[\u{1F1E6}-\u{1F1FF}]{2}/gu)) {
    const hit = FLAG_TO_REGION.get(m[0]);
    if (hit && (!flagHit || m.index < flagHit[0])) flagHit = [m.index, hit];
  }
  // NF/AI/CF/WS/SS/TLS 在节点名里多是 Netflix/AI/Cloudflare/WebSocket/
  // Shadowsocks/TLS 等协议或服务缩写，不是诺福克岛/安圭拉/中非/萨摩亚/
  // 南苏丹/图卢兹机场，字母代码识别时跳过，避免抢走国旗与地名
  const AMBIGUOUS_CODES = new Set(["NF", "AI", "CF", "WS", "SS", "TLS"]);
  let codeHit = null;
  for (const m of name.matchAll(/(?<![A-Za-z])([A-Za-z]{2,3})(?![A-Za-z])/g)) {
    if (AMBIGUOUS_CODES.has(m[1].toUpperCase())) continue;
    const hit = CODE_TO_REGION.get(m[1].toUpperCase());
    if (!hit) continue;
    if (m[1] !== m[1].toUpperCase()) {
      const before = name[m.index - 1] || "", after = name[m.index + m[1].length] || "";
      const common = ["in","us","it","be","at","is","am","do","me","so","to","no","or","an","as","by","go","he","if","my","of","oh","on","up","we"];
      if (common.includes(m[1].toLowerCase()) && !/[-_/|[\]()（）·:]/.test(before) && !/[-_/|[\]()（）·:0-9]/.test(after)) continue;
    }
    if (m[1].toUpperCase() === "CN" && /[0-9]/.test(name[m.index + m[1].length] || "")) continue;
    if (!codeHit) codeHit = hit;
  }
  const candidates = [];
  for (const ch of new Set(lower)) { const b = BUCKETS.get(ch); if (b) candidates.push(...b); }
  candidates.sort((a, c) => c[2] - a[2]);
  const wordHits = [];
  for (const [matcher, label] of candidates) {
    if (wordHits.includes(label)) continue;
    if (matcher instanceof RegExp ? matcher.test(name) : lower.includes(matcher)) wordHits.push(label);
  }
  const wordHit = wordHits[0] || null;
  let result;
  if (name.includes("回国")) {
    result = CN_REGION; // 回国节点落地在国内，名字里的境外地名是出发地
  } else if (wordHit === CN_REGION) {
    // 中转命名「广州-日本」「上海-美国」「广州-JP」：大陆地名是入口，
    // 同时出现境外地名/国旗/代码时落地取境外，否则会被误归大陆
    // 进不了自动池、出口与所选地区不符
    result = wordHits.find(r => r !== CN_REGION)
      || (flagHit && flagHit[1] !== CN_REGION ? flagHit[1] : null)
      || (codeHit && codeHit !== CN_REGION ? codeHit : null)
      || CN_REGION;
  } else {
    // 无地名命中时国旗优先于字母代码：「🇸🇬 NF 01」是新加坡 Netflix 节点，
    // 不是诺福克岛
    result = wordHit || (flagHit && flagHit[1]) || codeHit || OTHER_REGION;
  }
  regionCache.set(name, result);
  return result;
}
function multiplierOf(name) {
  let m = name.match(/倍率\s*[:：]?\s*(\d+(?:\.\d+)?)/)
       || name.match(/(?:^|[\s|\-_/[(（·])[x×](\d+(?:\.\d+)?)(?![\d.a-zA-Z])/i)
       || name.match(/(?:^|[\s|\-_/[(（·\u4e00-\u9fff])(\d+(?:\.\d+)?)\s*(?:x|倍(?!速))(?![a-z])/i);
  const v = m ? parseFloat(m[1]) : 1;
  return Number.isFinite(v) && v > 0 ? v : 1;
}
// 只认明确家宽表述：「原生 IP」只是 IP 归属类型、ISP 多为机房商家名，
// 算进来会让家宽组被普通机房节点填满，故不收
const isResidentialName = n => /家宽|住宅|家庭宽带|residential/i.test(n);

// ---------- 组工厂 ----------
// 所有自动池（地区/全局/低倍率/高倍率/家宽）用 Concord 原生 smart 组：
// 按测速延迟 + 真实连接成败打分选节点，同一网站一小时内记住出口，
// 不频繁换节点；服务组与静态组保持 select 手动外壳，其自动选项即这些 smart 池。
// smart 是 Concord 专有类型，本脚本只适用于新版 FlClash，勿用于 mihomo 客户端。
// 手动 select 永远在最外层，用户选择不被自动覆盖。
// 测速状态码：Apple 测试页只回 200，认宽了会把回 502/503 的死节点
// 当可用；服务测速地址只认 200 也不行（google/paypal 回 302、chatgpt
// 常回 403 挑战页，能回 403 说明链路与出口可达），故认一组明确集合，
// 429/5xx 不再算可用，避免把被限流/后端挂掉的节点测成活节点
const expectedStatus = url => url === TEST_URL ? "200" : "200/204/301/302/307/308/401/403";
function autoPool(name, members, smart, opts) {
  const url = (opts && opts.url) || TEST_URL;
  const useSmart = smart && SMART;
  const g = { name, type: useSmart ? "smart" : "url-test", proxies: members,
    hidden: true, url, interval: (opts && opts.interval) || (useSmart ? 300 : 600),
    // tolerance 滞后：新节点须快过当前节点这么多 ms 才换，防延迟小幅
    // 波动就跨地区漂移出口（谷歌等对出口 IP 变化敏感，会判异常流量）
    tolerance: (opts && opts.tolerance) || 100, lazy: true,
    timeout: 5000, "max-failed-times": 3,
    "expected-status": expectedStatus(url),
    "empty-fallback": "REJECT" };
  if (useSmart) {
    // policy-priority：延迟除以系数，>1 更优先，首个匹配生效。
    // 家里电信宽带：电信优化节点加权、移联节点降权；
    // 全局池再给日本/新加坡加权（看视频延迟与解锁更稳）。
    g["policy-priority"] = name === "自动选择"
      ? "电信:1.3;移联:0.8;日本|新加坡:1.2"
      : "电信:1.3;移联:0.8";
  }
  return g;
}

// 地区容灾组（fallback）：按偏好顺序测活，当前地区不通自动切下一地区，
// 恢复后自动切回。AI 组不加（出口地区敏感，不自动漂移）。
const AI_GROUP_SET = new Set(["ChatGPT","Claude","Gemini","Grok","Copilot","Perplexity","Muse","AI"]);
function regionFallback(name, pref, regionNames, test, onlyPref) {
  // 容灾尾部不放澳门：澳门节点少且不少服务按国内处理，容灾要的是稳，
  // 不值得为它多测一轮；香港/台湾是常用解锁地区，保留在尾部兜底
  // onlyPref（Emby）：容灾只在偏好地区内切（港→台→新→韩），尾部不补
  // 日本等其他地区，防容灾切到被 Emby 服务器屏蔽的日本出口
  const ordered = onlyPref ? pref.filter(r => regionNames.includes(r))
    : [...pref.filter(r => regionNames.includes(r)),
    ...regionNames.filter(r => !pref.includes(r) && r !== CN_REGION && r !== OTHER_REGION && r !== "🇲🇴 澳门")];
  if (ordered.length < 2) return null;
  // 容灾直接测地区自动池，不经地区 select 外壳：地区组里手动钉的节点死了，
  // 不会让整个地区被误判不通而跳走；容灾出口也始终是该地区自动选优结果
  return { name: `${name}·地区容灾`, type: "fallback", proxies: ordered.map(r => `${r}·自动`),
    hidden: true, url: test, interval: 600, lazy: true, // lazy：组被使用时才测活；容灾是兜底，600s 测活减半开销
    timeout: 5000, "max-failed-times": 3, "expected-status": expectedStatus(test) };
}
const selectGroup = (name, members, ic, test, hidden) => {
  const g = { name, type: "select", proxies: [...new Set(members)], icon: ic };
  if (test) g.url = test;
  if (hidden) g.hidden = true;
  return g;
};

// ---------- 规则编译（平铺 proxies 与纯 proxy-providers 共用） ----------
function buildRules() {
const rules = [
  "RULE-SET,private-site,DIRECT",
  "RULE-SET,private-ip,DIRECT,no-resolve",
  // Telegram DC 裸 IP 前置（MTProto 上传/下载/通话不带域名）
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
  "DOMAIN-SUFFIX,push.apple.com,DIRECT",
  "DOMAIN,captive.apple.com,DIRECT",
  "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
  "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
  "DST-PORT,123,DIRECT",
  // HentaiPark 聚合多站点，域名五花八门易被 ads/cn 规则截胡，
  // 进程规则前置整应用走 E-Hentai 组（默认最快，容灾兜底）
  "PROCESS-NAME,com.hentaipark.hentai_park,E-Hentai",
  // 进程规则在安卓 TUN 下不一定命中，源站+CDN 域名规则作主力兜底，
  // 排在 ads/cn 之前防截胡（清单见 rules/hentaipark.list）
  "RULE-SET,own-hentaipark,E-Hentai",
  // Emby 客户端进程前置整应用走 Emby 组：机场 Emby 服务器域名不可预知，
  // 域名规则只能兜官网/Connect，进程是主力（TUN 下命中率有限，双保险）。
  // 包名已查证：Yamby/官方/AfuseKt/Hills/VidHub/官方 TV 版
  "PROCESS-NAME,com.hush.yamby,Emby",
  "PROCESS-NAME,com.mb.android,Emby",
  "PROCESS-NAME,tv.emby.embyatv,Emby",
  "PROCESS-NAME,com.attempt.afusekt,Emby",
  "PROCESS-NAME,com.mountains.hills,Emby",
  "PROCESS-NAME,com.oumi.utility.media.hub,Emby",
  // Play 商店下载域名显式前置：防 ads/games-cn 等前置集截走下载连接，
  // 也防未知下载子域落兜底（商店更新失败的常见分流原因）
  "DOMAIN-SUFFIX,play.google.com,谷歌",
  "DOMAIN-SUFFIX,play.googleapis.com,谷歌",
  "DOMAIN-SUFFIX,play-fe.googleapis.com,谷歌",
  "DOMAIN-SUFFIX,android.clients.google.com,谷歌",
  "DOMAIN-SUFFIX,dl.google.com,谷歌",
  "DOMAIN-SUFFIX,dl-ssl.google.com,谷歌",
  "DOMAIN-SUFFIX,googleplay.com,谷歌",
  "DOMAIN-SUFFIX,gvt1.com,谷歌",
  "DOMAIN-SUFFIX,gvt2.com,谷歌",
  "DOMAIN-SUFFIX,gvt3.com,谷歌",
  "DOMAIN-SUFFIX,gvt5.com,谷歌",
  // 商店/服务框架进程前置：整应用走谷歌组，未知下载域名/裸 IP 不落兜底
  // （进程规则原在最后，域名没命中才查；TUN 下命中率有限，故与域名规则双保险）
  "PROCESS-NAME,com.android.vending,谷歌",
  "PROCESS-NAME,com.google.android.gms,谷歌",
  "PROCESS-NAME,com.google.android.gms.persistent,谷歌",
  "PROCESS-NAME,com.google.android.gms.unstable,谷歌",
  "PROCESS-NAME,com.google.android.gsf,谷歌",
  "RULE-SET,own-finance,国内流量",
  // IP 检测走主代理（仪表盘出口显示跟主代理一致）
  "RULE-SET,own-ip-check,主代理",
  "RULE-SET,ads,REJECT",
  // apple-cn / microsoft-cn / games-cn / games-download-cn 必须排在
  // 对应的 apple-site / microsoft-site / steam-site 及宽泛显式域名之前，
  // 否则国区 CDN 与 Steam 游戏下载会被整片截到代理组。
  "RULE-SET,apple-cn,国内流量",
  "RULE-SET,microsoft-cn,国内流量",
  "RULE-SET,games-cn,国内流量",
  "RULE-SET,games-download-cn,国内流量"
];
// ★ 顺序关键：显式域名 + 各服务 site 规则集必须在 geolocation-cn / cn-site 之前。
// cn-site(geosite/cn.mrs) 收着 google.cn、apple.com.cn、microsoft.com(CN) 等
// 「海外服务在国内的站点」，一旦排在这些显式规则前面，会把它们整片截到
// 「国内流量」组，服务分流规则形同虚设。
// 相对次序保持：AI → YouTube → 谷歌 → 其余服务（Gemini/YouTube 子域不被
// google.com 这类宽泛规则抢走）。
const AI_GROUPS = ["ChatGPT", "Claude", "Gemini", "Grok", "Copilot", "Perplexity", "Muse", "AI"];
const explicitOrder = [...AI_GROUPS, "YouTube", "谷歌", ...SERVICES.map(s => s[0]).filter(n => ![...AI_GROUPS,"YouTube","谷歌"].includes(n))];
for (const name of explicitOrder)
  rules.push(`RULE-SET,own-${OWN_SETS[name]},${name}`);
// site 规则集同显式域名次序：google-site 含 youtube 域名，必须排在 youtube-site 之后
for (const name of explicitOrder) {
  const svc = SERVICES.find(x => x[0] === name);
  if (svc && svc[4]) rules.push(`RULE-SET,${svc[4]},${name}`);
}
rules.push(
  "DOMAIN-SUFFIX,cn,国内流量",
  "RULE-SET,geolocation-cn,国内流量",
  "RULE-SET,cn-site,国内流量"
);
for (const [, , , , , ipSet] of SERVICES) {
  if (ipSet) rules.push(`RULE-SET,${ipSet},${SERVICES.find(s => s[5] === ipSet)[0]},no-resolve`);
}
rules.push("RULE-SET,cn-ip,国内流量,no-resolve");
// 进程规则最后（MATCH 前）：只有域名/IP 都没命中的连接才查进程
for (const [pkg, grp] of PROCESS_RULES) rules.push(`PROCESS-NAME,${pkg},${grp}`);
// 不加 NETWORK,UDP,REJECT：未命中规则的 UDP（QUIC/游戏/通话）走兜底
// 主代理，不整体拦掉
rules.push("MATCH,兜底");

  return rules;
}
function buildProviders() {
const providers = {
  "private-site": ruleSet("geosite/private.mrs", "domain"),
  "private-ip": ruleSet("geoip/private.mrs", "ipcidr"),
  "ads": ruleSet("geosite/category-ads-all.mrs", "domain"),
  "geolocation-cn": ruleSet("geosite/geolocation-cn.mrs", "domain"),
  "cn-site": ruleSet("geosite/cn.mrs", "domain"),
  "apple-cn": ruleSet("geosite/apple@cn.mrs", "domain"),
  "microsoft-cn": ruleSet("geosite/microsoft@cn.mrs", "domain"),
  "games-cn": ruleSet("geosite/category-games@cn.mrs", "domain"),
  "games-download-cn": ruleSet("geosite/category-game-platforms-download@cn.mrs", "domain"),
  "cn-ip": ruleSet("geoip/cn.mrs", "ipcidr"),
};
const SITE_PATHS = { "ai-site":"geosite/category-ai-!cn.mrs", "youtube-site":"geosite/youtube.mrs",
  "netflix-site":"geosite/netflix.mrs", "tiktok-site":"geosite/tiktok.mrs",
  "spotify-site":"geosite/spotify.mrs", "telegram-site":"geosite/telegram.mrs",
  "facebook-site":"geosite/facebook.mrs", "twitter-site":"geosite/twitter.mrs",
  "discord-site":"geosite/discord.mrs", "github-site":"geosite/github.mrs",
  "microsoft-site":"geosite/microsoft.mrs", "apple-site":"geosite/apple.mrs",
  "steam-site":"geosite/steam.mrs", "google-site":"geosite/google.mrs" };
const IP_PATHS = { "telegram-ip":"geoip/telegram.mrs", "facebook-ip":"geoip/facebook.mrs",
  "twitter-ip":"geoip/twitter.mrs", "netflix-ip":"geoip/netflix.mrs", "google-ip":"geoip/google.mrs" };
for (const slug of Object.values(OWN_SETS)) providers[`own-${slug}`] = ownSet(slug);
providers["own-finance"] = ownSet("finance");
providers["own-ip-check"] = ownSet("ip-check");
providers["own-hentaipark"] = ownSet("hentaipark");
for (const [k, p] of Object.entries(SITE_PATHS)) providers[k] = ruleSet(p, "domain");
for (const [k, p] of Object.entries(IP_PATHS)) providers[k] = ruleSet(p, "ipcidr");

  return providers;
}

function baseOut(groups, proxies, providers, rules) {
const out = {
  mode: "rule",
  "log-level": "warning",
  ipv6: true,
  "unified-delay": true,
  "tcp-concurrent": true,
  "keep-alive-interval": 45, "keep-alive-idle": 45,
  "find-process-mode": "strict",
  profile: { "store-selected": true, "store-fake-ip": true },
  ntp: { enable: true, "write-to-system": false, server: "ntp.aliyun.com", port: 123, interval: 30 }, // interval 单位是分钟（mihomo 文档），30 为默认值
  hosts: {
    "services.googleapis.cn": "services.googleapis.com",
    "doh.pub": ["1.12.12.12", "120.53.53.53"],
    "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
    "+.mcdn.bilivideo.com": ["0.0.0.0"],
    "+.mcdn.bilivideo.cn": ["0.0.0.0"],
    "+.edge.mountaintoys.cn": ["0.0.0.0"],
    "+.h2.smtcdns.net": ["0.0.0.0"]
  },
  proxies,
  "proxy-groups": groups,
  "rule-providers": providers,
  rules,
  dns: {
    enable: true, ipv6: true, "enhanced-mode": "fake-ip",
    "cache-algorithm": "arc", "use-hosts": true, "use-system-hosts": true,
    "respect-rules": false, "prefer-h3": false,
    "fake-ip-range": "198.18.0.1/15", "fake-ip-range6": "2001:2::1/48",
    "fake-ip-filter": ["rule-set:cn-site", "rule-set:private-site",
      "+.mtalk.google.com", "+.fcm.googleapis.com", "*.lan", "*.local", "+.home.arpa",
      "+.in-addr.arpa", "+.ip6.arpa", "+.msftconnecttest.com", "+.msftncsi.com",
      "captive.apple.com", "+.ntp.org", "time.apple.com", "time.windows.com",
      "localhost.ptlogin2.qq.com", "+.stun.*.*", "+.stun.*.*.*",
      "+.srv.nintendo.net", "+.stun.playstation.net", "+.battlenet.com.cn",
      "rule-set:own-finance"],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    // 海外解析走 DoH 经主代理（TCP，可靠；明文 UDP 经代理常被节点拒/超时）
    nameserver: ["https://1.1.1.1/dns-query#主代理", "https://8.8.8.8/dns-query#主代理"],
    // 纯 IP 的 nameserver 不需要 #策略后缀（# 只对 DoH/DoT 这类 URL 有意义），
    // 而且这两个键本身固定走直连；去掉可避免部分内核把它当 URL 解析报错
    "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
    "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
    "direct-nameserver-follow-policy": true,
    "nameserver-policy": {
      "rule-set:cn-site": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
      "+.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
      "rule-set:own-finance": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"],
      "+.mtalk.google.com": ["https://8.8.8.8/dns-query#谷歌", "https://1.1.1.1/dns-query#谷歌"],
      "+.fcm.googleapis.com": ["https://8.8.8.8/dns-query#谷歌", "https://1.1.1.1/dns-query#谷歌"],
      "rule-set:private-site": ["system"]
    }
  }
  // 不开 sniffer：fake-ip 已知域名，嗅探只加延迟；纯 IP 靠 IP 集+进程规则
};
if (CORE === "concord") {
  // Concord/FlClash TUN：BBR 拥塞控制（高延迟上传吞吐），其余交给客户端
  out.tun = { enable: true, "auto-route": true, "strict-route": true,
    "auto-detect-interface": true, "congestion-controller": "bbr",
    "dns-hijack": ["any:53", "tcp://any:53"] };
}
  return out;
}

// 纯 proxy-providers 订阅：脚本执行时拿不到 provider 里的节点名，
 // 无法做地区分组与垃圾过滤。保留 provider 原样，组用 use 引用全部节点，
 // 规则/规则集/DNS 与平铺版完全一致；非 AI 组默认自动选择（全节点测速
 // 选优），AI 组默认主代理手动选，出口不自动漂移。
function providerMain(pp, providerNames) {
  const use = [...providerNames];
  const auto = autoPool("自动选择", [], CORE === "concord");
  auto.use = use;
  const groups = [auto];
  const withUse = g => { g.use = use; return g; };
  groups.push(withUse(selectGroup("主代理", ["自动选择"], ICONS.proxy, TEST_URL)));
  groups.push(withUse(selectGroup("静态", [], ICONS.static, TEST_URL)));
  groups.push(selectGroup("国内流量", ["DIRECT"], ICONS.cn, "https://www.baidu.com/"));
  for (const [name, ic, test] of SERVICES) {
    const members = AI_GROUP_SET.has(name) ? ["主代理"] : ["自动选择", "主代理"];
    groups.push(withUse(selectGroup(name, members, ic, test)));
  }
  groups.push(selectGroup("兜底", ["主代理"], ICONS.final, TEST_URL));
  groups.push(selectGroup("GLOBAL", ["主代理"], ICONS.proxy, TEST_URL, true));
  const out = baseOut(groups, [], buildProviders(), buildRules());
  delete out.proxies;
  out["proxy-providers"] = Object.fromEntries(providerNames.map(n => [n, pp[n]]));
  return out;
}

function main(params) {
  if (!params || !Array.isArray(params.proxies) || params.proxies.length === 0) {
    const pp = params && params["proxy-providers"];
    const providerNames = pp && typeof pp === "object"
      ? Object.keys(pp).filter(k => pp[k] && typeof pp[k] === "object" && typeof pp[k].type === "string")
      : [];
    if (providerNames.length) return providerMain(pp, providerNames);
    throw new Error("H°21: 订阅里没有可用节点（需要平铺 proxies 或 proxy-providers 格式）");
  }
  const RESERVED = new Set(["DIRECT","REJECT","REJECT-DROP","GLOBAL","PASS","COMPATIBLE",
    "主代理","静态","国内流量","兜底","自动选择","家宽节点","家宽自动","低倍率节点","高倍率节点",
    "低倍率自动","高倍率自动", OTHER_REGION, ...SERVICES.map(s => s[0]), ...REGIONS.map(r => r[0])]);
  const nodes = [], meta = new Map(), seenExact = new Set(), usedNames = new Set(), rename = new Map();
  for (const raw of params.proxies) {
    if (!raw || typeof raw !== "object") continue;
    const node = normalizeNode(raw);
    if (!isUsableNode(node)) continue;
    // 去重不看 name：同 server/凭据不同名的重复节点只留一个；但地区/
    // 倍率/家宽属性不同不算重复（名字携带的分组信息不能误杀）
    const { name: _nm, ...nodeKey } = node;
    const exact = JSON.stringify(canonical(nodeKey)) + "|" + regionOf(node.name)
      + "|" + multiplierOf(node.name) + "|" + isResidentialName(node.name);
    if (seenExact.has(exact)) continue;
    seenExact.add(exact);
    const origName = node.name;
    // 节点名与脚本生成的隐藏组（XX·自动 / XX·地区容灾）重名会让内核报重名错误
    let name = (RESERVED.has(origName) || /·(自动|地区容灾|最快|最快池)$/.test(origName)) ? `${origName} 节点` : origName;
    if (usedNames.has(name)) { let i = 2; while (usedNames.has(`${name} #${i}`)) i++; name = `${name} #${i}`; }
    usedNames.add(name); node.name = name;
    if (!rename.has(origName)) rename.set(origName, name);
    nodes.push(node);
    meta.set(name, { region: regionOf(name), mult: multiplierOf(name),
      residential: isResidentialName(name), udp: udpScore(node) });
  }
  if (!nodes.length) throw new Error("H°21: 过滤后没有可用节点");
  const scriptGroups = new Set(["主代理","静态","国内流量","兜底","自动选择","GLOBAL",
    ...SERVICES.map(x => x[0])]);
  for (const n of nodes) { const m = meta.get(n.name);
    if (m.mult < 1 || (/低倍/.test(n.name) && m.mult <= 1)) { scriptGroups.add("低倍率节点"); scriptGroups.add("低倍率自动"); }
    if (m.mult > 1 || (/高倍/.test(n.name) && m.mult >= 1)) { scriptGroups.add("高倍率节点"); scriptGroups.add("高倍率自动"); }
    if (m.residential) { scriptGroups.add("家宽节点"); scriptGroups.add("家宽自动"); } }
  for (const n of nodes) { scriptGroups.add(meta.get(n.name).region); scriptGroups.add(`${meta.get(n.name).region}·自动`); }
  const origGroups = new Map();
  for (const g of (Array.isArray(params["proxy-groups"]) ? params["proxy-groups"] : []))
    if (g && typeof g.name === "string" && Array.isArray(g.proxies)) origGroups.set(g.name.trim(), g);
  const extraGroups = [], extraNames = new Set();
  for (const n of nodes) {
    const d = typeof n["dialer-proxy"] === "string" ? n["dialer-proxy"].trim() : n["dialer-proxy"];
    if (!d) { delete n["dialer-proxy"]; continue; }
    const t = rename.get(d);
    if (t && t !== n.name) { n["dialer-proxy"] = t; continue; }
    // dialer-proxy 指向脚本组（主代理/服务组/地区组等）会成环或让出口与所选不符，
    // 只保留指向「国内流量」的免流前置；其余删掉走直连节点本身
    if (d === "国内流量") { n["dialer-proxy"] = d; continue; }
    if (scriptGroups.has(d)) { delete n["dialer-proxy"]; continue; }
    if (origGroups.has(d) && !RESERVED.has(d) && !/·(自动|地区容灾|最快|最快池)$/.test(d) && !usedNames.has(d)) {
      if (!extraNames.has(d)) {
        const og = origGroups.get(d);
        const members = [...new Set(og.proxies.map(m => {
          const t = String(m).trim();
          return rename.get(t) || (t === "DIRECT" || t === "国内流量" ? t : null);
        }).filter(m => m && m !== n.name))];
        if (members.length) {
          // 保留原前置组类型：url-test/fallback 不能降级成 select 钉死第一个成员
          const eg = { name: d, proxies: members, hidden: true };
          if (["url-test","fallback","load-balance"].includes(og.type)) {
            eg.type = og.type; eg.url = og.url || TEST_URL;
            eg.interval = Number(og.interval) > 0 ? Number(og.interval) : 300;
            eg.lazy = true; eg.timeout = 5000; eg["expected-status"] = expectedStatus(eg.url);
            if (og.type === "url-test") eg.tolerance = Number(og.tolerance) >= 0 ? Number(og.tolerance) : 50;
          } else eg.type = "select";
          extraGroups.push(eg); extraNames.add(d);
        }
      }
      if (extraNames.has(d)) { n["dialer-proxy"] = d; continue; }
    }
    delete n["dialer-proxy"];
  }
  const names = nodes.map(n => n.name);
  const byRegion = new Map();
  for (const n of nodes) {
    const r = meta.get(n.name).region;
    if (!byRegion.has(r)) byRegion.set(r, []);
    byRegion.get(r).push(n.name);
  }
  // dialer-proxy 成环检测：节点→节点互指、节点→前置组（组里含它自己）、
  // 国内节点→国内流量（组里含国内节点）都会成环让内核报错或连接死循环。
  // 沿 dialer 链能走回自己的节点，删掉它的 dialer-proxy 直连本身
  {
    const adjacency = new Map();
    for (const n of nodes) if (n["dialer-proxy"]) adjacency.set(n.name, [n["dialer-proxy"]]);
    for (const g of extraGroups) adjacency.set(g.name, g.proxies);
    adjacency.set("国内流量", byRegion.get(CN_REGION) || []);
    for (const n of nodes) {
      if (!n["dialer-proxy"]) continue;
      const seen = new Set(), stack = [n["dialer-proxy"]];
      let cyclic = false;
      while (stack.length) {
        const cur = stack.pop();
        if (cur === n.name) { cyclic = true; break; }
        if (seen.has(cur)) continue;
        seen.add(cur);
        for (const nxt of adjacency.get(cur) || []) stack.push(nxt);
      }
      if (cyclic) delete n["dialer-proxy"];
    }
  }
  const REGION_PREF = [HK, TW, JP, SG, US, KR, GB, DE, "🇫🇷 法国", "🇨🇦 加拿大", "🇦🇺 澳大利亚"];
  const rank = r => { const i = REGION_PREF.indexOf(r);
    return i >= 0 ? i : r === CN_REGION ? 900 : r === OTHER_REGION ? 999 : 100; };
  const regionNames = [...byRegion.keys()].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  // 自动池成员筛选：排除高倍率（防烧流量）与明确不支持 UDP 的节点（TG/QUIC 不掉线），
  // 筛完为空则回退全量，绝不留空池
  const poolMembers = list => {
    const cheap = list.filter(n => meta.get(n).mult <= 1);
    const base = cheap.length ? cheap : list;
    const udpOk = base.filter(n => meta.get(n).udp > 0);
    return udpOk.length ? udpOk : base;
  };
  // 默认选最快：非 AI 组默认项为「XX·最快」fallback 包装，第一顺位是
  // 全地区节点的最快池（排除国内/未知地区，服务测速地址、600s lazy，
  // 电信加权保留），最快池几乎全不行（测活连续失败）才切地区容灾，
  // 恢复后自动切回。地区容灾仍保留在组内可手动选。
  // 包装层 max-failed-times=3：最快池当前节点偶发测活失败时先由池内
  // 换节点，不会立刻误切容灾；直测最快池本身，不经手动钉选。
  // 最快池含港澳台：按各服务测速地址实测选优，港台延迟低、解锁好，
  // 测活本身能验服务可达性；与下方「自动选择」排除港澳台不同——那是
  // 无服务语义的通用池，怕出口被部分服务按国内处理，故保守排除
  const foreignNodes = names.filter(n => ![CN_REGION, OTHER_REGION].includes(meta.get(n).region));
  const fastestNodes = poolMembers(foreignNodes.length ? foreignNodes : names);
  const makeFastest = (name, pref, test) => {
    const poolName = `${name}·最快池`;
    // 账号/支付类对出口地区变化敏感（谷歌跨地区漂移已被判异常流量，
    // PayPal 风控、Steam 商店区、Apple/Microsoft/Meta/X/Discord 账号
    // 安全同理），其最快池只在各自偏好地区（与容灾偏好一致）内选最快，
    // 收窄出口地区范围；偏好地区无节点时回退全地区最快池，绝不留空池。
    // 视频类（YouTube/Netflix/TikTok/Spotify）不限制，港台最快照常可用
    const PREF_LIMITED = ["谷歌", "PayPal", "Steam", "Apple", "Microsoft", "Meta", "X", "Discord", "Emby"];
    const prefNodes = PREF_LIMITED.includes(name)
      ? poolMembers(foreignNodes.filter(n => pref.includes(meta.get(n).region))) : [];
    // Emby 偏好地区无节点时回退也先排除日本（服务器屏蔽日本 IP），
    // 实在只有日本节点才用日本，绝不留空池
    const nonJpNodes = name === "Emby"
      ? poolMembers(foreignNodes.filter(n => meta.get(n).region !== JP)) : [];
    const members = prefNodes.length ? prefNodes
      : (nonJpNodes.length ? nonJpNodes : fastestNodes);
    // 最快池跨地区选优，出口漂移风险最高：测活拉长到 600s、tolerance
    // 提到 200ms，新节点明显更快才换，宁可慢一点也别频繁换出口 IP
    const pool = autoPool(poolName, members, true, { url: test, interval: 600, tolerance: 200 });
    const fb = regionFallback(name, pref, regionNames, test, name === "Emby");
    if (!fb) return { groups: [pool], def: poolName, fbName: null };
    const wrap = { name: `${name}·最快`, type: "fallback", proxies: [poolName, fb.name],
      hidden: true, url: test, interval: 600, lazy: true,
      // 包装层测活与最快池同为 600s、连续失败 5 次才切容灾：偶发失败
      // 先由池内换节点，避免包装层在最快池/容灾之间来回跳造成出口漂移
      timeout: 5000, "max-failed-times": 5, "expected-status": expectedStatus(test) };
    return { groups: [pool, fb, wrap], def: wrap.name, fbName: fb.name };
  };
  const groups = [...extraGroups];
  // 地区组：select 外壳（可手动钉节点），第一项自动池（smart）
  for (const r of regionNames) {
    const all = byRegion.get(r), autoName = `${r}·自动`;
    groups.push(autoPool(autoName, poolMembers(all), true));
    groups.push(selectGroup(r, [autoName, ...all], icon("proxy"), TEST_URL, true));
  }
  const lowNodes = names.filter(n => meta.get(n).mult < 1 || (/低倍/.test(n) && meta.get(n).mult <= 1));
  const premiumNodes = names.filter(n => meta.get(n).mult > 1 || (/高倍/.test(n) && meta.get(n).mult >= 1));
  const residentialNodes = names.filter(n => meta.get(n).residential);
  // 低/高倍率/家宽自动池排除国内节点：否则选了家宽节点出口可能跳回国内
  // （手动列表里仍保留国内家宽节点，想用可手动钉）
  const nonCn = list => { const f = list.filter(n => meta.get(n).region !== CN_REGION); return f.length ? f : list; };
  if (lowNodes.length) groups.push(autoPool("低倍率自动", poolMembers(nonCn(lowNodes)), true));
  if (premiumNodes.length) { const pu = nonCn(premiumNodes).filter(n => meta.get(n).udp > 0); groups.push(autoPool("高倍率自动", pu.length ? pu : nonCn(premiumNodes), true)); }
  if (residentialNodes.length) groups.push(autoPool("家宽自动", poolMembers(nonCn(residentialNodes)), true));
  const autoAll = names.filter(n => ![CN_REGION, HK, TW, "🇲🇴 澳门", OTHER_REGION].includes(meta.get(n).region)); // 未知地区可能是国内入口，港澳台部分服务按国内处理，都不进全局自动池
  groups.push(autoPool("自动选择", poolMembers(autoAll.length ? autoAll : names), true));
  const poolOptions = ["自动选择",
    ...(residentialNodes.length ? ["家宽节点"] : []),
    ...(lowNodes.length ? ["低倍率节点"] : []),
    ...(premiumNodes.length ? ["高倍率节点"] : []), "静态"];
  const mainPref = [JP, SG, KR, US].find(r => regionNames.includes(r));
  // 主代理/服务组成员不放中国大陆与未知地区：残留选中会让出口莫名回国/跳未知，
  // 国内节点走「国内流量」、未知节点走「静态」手动选即可
  const foreignRegions = regionNames.filter(r => r !== CN_REGION && r !== OTHER_REGION);
  const mainMembers = mainPref ? [mainPref, ...foreignRegions.filter(r => r !== mainPref), ...poolOptions] : [...foreignRegions, ...poolOptions];
  const appMembers = ["主代理", ...foreignRegions, ...poolOptions];
  const mainFast = makeFastest("主代理", [JP, SG, KR, US], TEST_URL);
  groups.push(...mainFast.groups);
  groups.push(selectGroup("主代理",
    [mainFast.def, ...(mainFast.fbName ? [mainFast.fbName] : []), ...mainMembers], ICONS.proxy, TEST_URL));
  const staticOrder = [...names].sort((a, b) =>
    rank(meta.get(a).region) - rank(meta.get(b).region) || a.localeCompare(b, "zh"));
  groups.push(selectGroup("静态", staticOrder, ICONS.static, TEST_URL));
  const cnNodes = byRegion.get(CN_REGION) || [];
  groups.push(selectGroup("国内流量",
    ["DIRECT", ...(cnNodes.length ? [CN_REGION, ...cnNodes] : [])], ICONS.cn, "https://www.baidu.com/"));
  for (const [name, ic, test, pref] of SERVICES) {
    const def = pref.find(r => regionNames.includes(r));
    const fast = AI_GROUP_SET.has(name) ? null : makeFastest(name, pref, test);
    if (fast) groups.push(...fast.groups);
    // AI 组不放主代理/自动选择/家宽/低高倍率/静态：AI 出口地区敏感，
    // 主代理默认最快池、出口随最快节点漂移，残留选中会让 AI 出口漂移，
    // 与「AI 不容灾、默认美国手动」初衷矛盾；AI 只留地区组手动选。
    // 无偏好地区时 AI 仍只留境外地区组（无境外地区才退回主代理防空组）
    const members = AI_GROUP_SET.has(name)
      ? (def ? [def, ...foreignRegions.filter(r => r !== def)]
             : (foreignRegions.length ? foreignRegions : ["主代理"]))
      : (def ? [def, "主代理", ...foreignRegions.filter(r => r !== def), ...poolOptions]
             : appMembers);
    // 谷歌组默认地区容灾、最快第二：Play 商店下载会话中途出口漂移就失败，
    // 实测手动钉日本能更新、最快池默认会断；容灾按日→新→韩→美固定地区
    // 顺序，地区内自动池选优，出口地区稳定。无容灾组（偏好地区不足）时
    // 退回最快默认，绝不留空组。其余非 AI 组默认最快不变
    const fastMembers = !fast ? members
      : (name === "谷歌" && fast.fbName)
        ? [fast.fbName, fast.def, ...members]
        : [fast.def, ...(fast.fbName ? [fast.fbName] : []), ...members];
    groups.push(selectGroup(name, fastMembers, ic, test));
  }
  if (lowNodes.length) groups.push(selectGroup("低倍率节点", ["低倍率自动", ...lowNodes], ICONS.low, TEST_URL));
  if (premiumNodes.length) groups.push(selectGroup("高倍率节点", ["高倍率自动", ...premiumNodes], ICONS.premium, TEST_URL));
  if (residentialNodes.length) groups.push(selectGroup("家宽节点", ["家宽自动", ...residentialNodes], ICONS.home, TEST_URL));
  // 兜底只放主代理：MATCH 流量与未收录的 IP 检测域名都经兜底，
  // 若兜底留着静态等选项，历史选中残留会让出口在主代理与静态间来回跳。
  groups.push(selectGroup("兜底", ["主代理"], ICONS.final, TEST_URL));
  // GLOBAL 只放主代理：客户端仪表盘测出口 IP 走 GLOBAL，
  // 若 GLOBAL 里留着静态等选项，历史选中残留会让出口显示与主代理不符。
  groups.push(selectGroup("GLOBAL", ["主代理"], ICONS.proxy, TEST_URL, true));

  const rules = buildRules();
  const providers = buildProviders();
  const out = baseOut(groups, nodes, providers, rules);
  // 保留订阅私有节点 DNS/hosts（只保留与节点域名匹配的条目）
  const origDns = (params && params.dns) || {};
  const nodeServers = nodes.map(n => n.server.toLowerCase())
    .filter(x => x && !/^[0-9.]+$/.test(x) && !x.includes(":"));
  const matchNode = key => {
    const k = String(key).replace(/^\+\./, "").replace(/^\./, "").toLowerCase();
    return nodeServers.some(sv => sv === k || sv.endsWith("." + k) || k.endsWith("." + sv));
  };
  const privPolicy = {};
  for (const src of [origDns["nameserver-policy"], origDns["proxy-server-nameserver-policy"]]) {
    if (!src || typeof src !== "object") continue;
    for (const [k, v] of Object.entries(src)) {
      if (!matchNode(k)) continue;
      // 值里 #策略 引用了已被脚本移除的订阅组会让内核报错，只保留引用现存组的条目
      const vals = (Array.isArray(v) ? v : [v]).filter(x => {
        const mm = String(x).match(/#(.+)$/);
        return !mm || mm[1] === "DIRECT" || scriptGroups.has(mm[1]) || extraNames.has(mm[1]);
      });
      if (vals.length) privPolicy[k] = Array.isArray(v) ? vals : vals[0];
    }
  }
  if (Object.keys(privPolicy).length) out.dns["proxy-server-nameserver-policy"] = privPolicy;
  const PUBLIC_DNS = /223\.5\.5\.5|119\.29\.29\.29|114\.114|8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|alidns|doh\.pub|dns\.google|cloudflare|quad9|opendns|adguard/i;
  const origProxyDns = origDns["proxy-server-nameserver"];
  // 只保留真正的私有节点 DNS；回环/内网地址（如 subconverter 模板的 udp://127.0.0.1:7874）
  // 在手机上没有服务监听，保留会导致节点域名解析失败、全部超时
  const LOOPBACK_DNS = /(^|[/@])(127\.\d+\.\d+\.\d+|0\.0\.0\.0|localhost|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)([:/#]|$)/i;
  if (Array.isArray(origProxyDns) && origProxyDns.some(x => !PUBLIC_DNS.test(String(x)) && !LOOPBACK_DNS.test(String(x)))) {
    out.dns["proxy-server-nameserver"] = origProxyDns.filter(x => {
      if (LOOPBACK_DNS.test(String(x))) return false;
      const mm = String(x).match(/#(.+)$/);
      return !mm || mm[1] === "DIRECT" || scriptGroups.has(mm[1]) || extraNames.has(mm[1]);
    });
  }
  if (params.hosts && typeof params.hosts === "object") {
    for (const [k, v] of Object.entries(params.hosts)) {
      if (matchNode(k) && !(k in out.hosts)) out.hosts[k] = v;
    }
  }
  return out;
}
if (typeof module !== "undefined") module.exports = main;
