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

const REGIONS = [
  ["🇭🇰 香港", "Hong Kong", "HongKong", "HKG", "HK"],
  ["🇹🇼 台湾", "台灣", "Taiwan", "Taipei", "台北", "臺北", "TPE", "Kaohsiung", "高雄", "KHH", "Taichung", "台中", "臺中", "Tainan", "台南", "臺南", "TW"],
  ["🇲🇴 澳门", "澳門", "Macau", "Macao", "MFM", "MO"],
  ["🇨🇳 中国大陆", "国内", "回国", "大陆", "China Mainland", "Mainland China", "China", "CHN", "云南", "Yunnan", "内蒙古", "内蒙", "Inner Mongolia", "湖北", "Hubei", "湖南", "Hunan", "河北", "Hebei", "河南", "Henan", "山东", "Shandong", "山西", "Shanxi", "陕西", "Shaanxi", "安徽", "Anhui", "江西", "Jiangxi", "辽宁", "Liaoning", "吉林", "Jilin", "黑龙江", "Heilongjiang", "江苏", "Jiangsu", "浙江", "Zhejiang", "广东", "Guangdong", "广西", "Guangxi", "四川", "Sichuan", "贵州", "Guizhou", "海南", "Hainan", "甘肃", "Gansu", "青海", "Qinghai", "宁夏", "Ningxia", "新疆", "Xinjiang", "西藏", "Tibet", "福建", "Fujian", "北京", "Beijing", "PEK", "PKX", "上海", "Shanghai", "PVG", "SHA", "广州", "Guangzhou", "CAN", "深圳", "Shenzhen", "SZX", "成都", "Chengdu", "CTU", "TFU", "杭州", "Hangzhou", "HGH", "南京", "Nanjing", "NKG", "武汉", "Wuhan", "WUH", "西安", "Xi'an", "XIY", "重庆", "Chongqing", "CKG", "天津", "Tianjin", "TSN", "苏州", "Suzhou", "长沙", "Changsha", "CSX", "郑州", "Zhengzhou", "CGO", "青岛", "Qingdao", "TAO", "厦门", "Xiamen", "XMN", "昆明", "Kunming", "KMG", "大连", "Dalian", "DLC", "宁波", "Ningbo", "NGB", "合肥", "Hefei", "HFE", "福州", "Fuzhou", "FOC", "哈尔滨", "Harbin", "HRB", "济南", "Jinan", "TNA", "沈阳", "Shenyang", "SHE", "长春", "Changchun", "CGQ", "石家庄", "Shijiazhuang", "SJW", "太原", "Taiyuan", "TYN", "南昌", "Nanchang", "KHN", "贵阳", "Guiyang", "KWE", "南宁", "Nanning", "NNG", "兰州", "Lanzhou", "LHW", "海口", "Haikou", "HAK", "乌鲁木齐", "Urumqi", "URC", "呼和浩特", "Hohhot", "HET", "银川", "Yinchuan", "INC", "西宁", "Xining", "XNN", "拉萨", "Lhasa", "LXA", "东莞", "Dongguan", "佛山", "Foshan", "珠海", "Zhuhai", "ZUH", "中山", "Zhongshan", "惠州", "Huizhou", "CN"]
];
const OTHER_REGION = "🌍 其他地区";
const CN_REGION = "🇨🇳 中国大陆";
