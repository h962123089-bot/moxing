// H°21（基于 kanwox/Proxy-Rule 原脚本改造的通用版：手动 select 跟随主代理、地区 smart、五大应用组、主要软件大图标）
//
// 适配点：
// - 地区组改中文名（🇭🇰 香港 / 🇯🇵 日本 / 🇺🇸 美国 等），正则不变
// - 新增「🌍 其他地区」smart 组：收未达建组下限的单节点国家/未入表地区节点，避免 56 个节点只能在静态组里手选
// - smart 组权重：极速稳定/直连节点优先，试用节点降权
// - AI / TV / YouTube / TikTok / X 组默认出口排美国组在前（首选即默认）
// Concord 内核（https://github.com/concord-net/concord）的订阅覆写脚本。
// Concord 是独立的代理内核，配置采用 Clash 格式；本脚本从节点平铺的订阅
// 生成地区组、应用分流与 fake-ip DNS。
// 订阅中内核不支持的字段按黑名单静默丢弃，未知键保留；
// 客户端自管设置原样透传，仅删除内核不应用的死键（不改变任何生效设置）。
// 净化依据：Concord 内核配置解析与节点构建规范。
// 首次启动联网下载规则集，在日志确认全部下载成功。

// ── 可调参数（集中维护） ──
const CDN_PREFIX = "https://cdn.jsdmirror.com/gh"; // 规则集与图标镜像前缀（遇突发限流 403 可改用其他 GitHub 镜像）
const DEFAULT_IP_VERSION = "dual"; // 双栈偏好：dual(并发择优) / ipv6-prefer / ipv4-prefer
const REGION_GROUP_TYPE = "smart"; // 地区组类型：smart(Concord 原生智能组：支持失败自动换节点重拨与 1h 域名粘性) / url-test
const SMART_POLICY_PRIORITY = "专线|IPLC|IEPL|极速|稳定:1.5;试用:0.5";  // 可选 smart 组权重（分号分隔，如 "IPLC|IEPL:1.5;x3|3x:0.5"；Concord 因子 >1 表示优先，与 Surge 相反；留空不输出）
const REGION_MIN_NODES = 1;        // 达到该值才建组
const RS_INTERVAL = 259200;        // 规则集更新周期：3天（广告/分流规则更新更及时，流量可忽略）
const CN_DNS_DOH = [
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query"
];
const CN_DNS_PLAIN = ["223.5.5.5", "119.29.29.29"];
const TEST_URL_PROXY = "https://www.gstatic.com/generate_204";
const PREFER_H3 = false;          // DoH 并发尝试 HTTP/3：UDP 被限速或不支持时反而更慢
const BLOCK_QUIC = false;         // 拒绝非国内流量 UDP 443（REJECT-DROP）迫使回退 TCP；仅节点不支持 UDP 时开
const INHERIT_SUB_DNS = false;    // 是否继承无 fallback 订阅的 nameserver（默认锁定脚本内置海外代理 DoH 防泄漏）

// 部分客户端脚本引擎无 console.warn：统一经此降级输出，避免 TypeError 中断转换
const warnLog = (...args) => {
    if (typeof console === "undefined") return;
    if (typeof console.warn === "function") console.warn(...args);
    else if (typeof console.log === "function") console.log(...args);
};

const isPlainObject = value =>
    value &&
    typeof value === "object" &&
    !Array.isArray(value);

// UTF-8 字节数：snell 的 PSK/userkey 长度限制按字节计，不是 JS 字符数
const utf8Bytes = str => {
    let n = 0;
    for (let i = 0; i < str.length; i++) {
        const c = str.charCodeAt(i);
        if (c < 0x80) n += 1;
        else if (c < 0x800) n += 2;
        else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
            n += 4;
            i++;
        } else n += 3;
    }
    return n;
};

// ── 字段净化：黑名单与节点级助手 ──
// 只处理订阅透传内容；黑名单外的未知键保留

// Concord 未实现的 mihomo 扩展功能键（keys.rs TOP_T2），静默丢弃。
// allow-lan、lan-allowed-ips、lan-disallowed-ips、listeners、tunnels、ss-config、vmess-config、tuic-server 等均被 Concord 支持，
// geodata-mode、geosite-matcher、etag-support 已归入 TOP_INERT 静默忽略，均原样透传
const CONCORD_TOP_DROP = [
    "iptables", "clash-for-android", "inbound-tfo",
    "inbound-mptcp",
    "external-controller-pipe", "external-controller-unix",
    "external-controller-tls", "external-controller-routing-mark",
    "external-ui", "external-ui-url", "external-ui-name",
    "external-doh-server",
    "global-client-fingerprint",
    "lgbm-auto-update", "lgbm-update-interval", "lgbm-url"
];

// 内建策略名（含 Concord builtin.rs 的 7 个 REJECT-* 变体）。
// RULES 仅用于 DNS 连接按路由规则出站，不作为普通 dialer-proxy 出站目标
const BUILTIN_POLICIES = new Set([
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "REJECT-NO-DROP",
    "REJECT-TINYGIF",
    "REJECT-IMG",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-200",
    "REJECT-VIDEO",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
    "RULES"
]);

// 可作为出站（dialer-proxy / rule-provider.proxy）的内建策略名：
// Concord profile.rs Names::initial 将 GLOBAL 从 names.known 中排除（未显式定义 GLOBAL 组时引用 GLOBAL 会触发拒载），一并排除
const isOutboundBuiltin = name =>
    BUILTIN_POLICIES.has(name) &&
    name !== "RULES" &&
    name !== "GLOBAL" &&
    name !== "PASS" &&
    name !== "PASS-RULE" &&
    !name.startsWith("REJECT");

// 客户端设置段落中 Concord 不应用的死键：删除不改变任何生效设置，仅消除忽略告警。
// 内核读取并生效的设置（allow-lan、LAN 名单、端口等）及 INERT 静默键（tun.stack、gso-max-size 等）不在此列

// tun（keys.rs TUN_T2）
const CONCORD_TUN_DROP = [
    "dns-mode", "inet6-address",
    "iproute2-table-index", "iproute2-rule-index", "auto-redirect",
    "auto-redirect-input-mark", "auto-redirect-output-mark",
    "auto-redirect-iproute2-fallback-rule-index", "loopback-address",
    "route-address-set", "route-exclude-address-set",
    "include-uid-range", "exclude-uid-range",
    "exclude-src-port-range", "exclude-dst-port-range",
    "include-android-user", "include-package", "exclude-package",
    "include-mac-address", "exclude-mac-address",
    "endpoint-independent-nat", "icmp-timeout", "file-descriptor"
];

// tls 入站设置不被使用（custom-certifactes 生效，不删）
const CONCORD_TLS_DROP = [
    "certificate", "private-key", "client-auth-type",
    "client-auth-cert", "ech-key"
];

// amnezia-wg-option v3 中 Concord 不应用的子键（proxy/warn.rs），删除消告警。
// random-trailers 部分生效、header-protection-key 生效，均不删；仅 v3 处理，
// 其余版本不产生这些告警
const CONCORD_AMNEZIA_DROP = [
    "content-padding-addition", "rekey-after-time", "rekey-timeout",
    "reject-after-time", "keepalive-timeout", "max-handshake-attempts",
    "disable-cookies"
];

// 不支持的节点类型（parse.rs T2_PROXY_TYPES）：保留会被 Concord 隔离，引用组拒绝连接
// type: tailscale 需通过顶层 mesh.tailscale 配置，节点级配置不被内核接受
const CONCORD_NODE_TYPE_DROP = new Set([
    "tailscale", "easytier", "zerotier", "sudoku", "trusttunnel"
]);

// 不支持的传输网络（parse.rs T2_NETWORKS）
const CONCORD_NETWORK_DROP = new Set(["mkcp", "kcp", "mekya"]);

// 不支持的 TLS 选项（parse.rs T2_TLS_KEYS）：出现即隔离节点（含 xhttp download-settings 内）
const CONCORD_TLS_OPT_DROP = ["restls-opts", "tlsmirror-opts"];

// 不支持的 ss 插件（parse.rs T2_SS_PLUGINS）
const CONCORD_SS_PLUGIN_DROP = new Set(["restls", "kcptun"]);

// ss 加密白名单（proxy/src/ss/crypto.rs parse_method + legacy 的 chacha20/xchacha20）：
// 内核仅接受白名单内的加密算法
const CONCORD_SS_CIPHER_OK = new Set([
    "none",
    "aes-128-gcm", "aes-256-gcm",
    "aes-128-ccm", "aes-256-ccm",
    "aes-128-gcm-siv", "aes-256-gcm-siv",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "2022-blake3-chacha8-poly1305",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "rc4-md5", "chacha20-ietf", "chacha20", "xchacha20"
]);

// Concord 不支持的 DNS 上游协议（剔除后若对应 policy 键为空则一并删除，避免形成 REFUSED 黑洞）
const CONCORD_DNS_SCHEME_DROP = /^(et|easytier|ts|tailscale):\/\//i;

// snell 合法 obfs-opts.mode 白名单（proxy/src/snell/mod.rs 仅认严格小写）
const CONCORD_SNELL_OBFS_OK = new Set(["", "tls", "http", "shadow-tls", "jls"]);

// wireguard / masque / openvpn 节点类型集合（用于 ip-stack 与 remote-dns-resolve 净化）
const CONCORD_TUN_PROXY_TYPES = new Set(["wireguard", "masque", "openvpn"]);

const isIpv4 = value => {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return false;
    return value.split(".").every(part => {
        if (part.length > 1 && part.startsWith("0")) return false;
        return Number(part) <= 255;
    });
};

const isIp = value => {
    if (isIpv4(value)) return true;
    if (!value.includes(":")) return false;
    const halves = value.split("::");
    if (halves.length > 2) return false;
    const splitGroups = s => (s === "" ? [] : s.split(":"));
    const left = splitGroups(halves[0]);
    const right = halves.length === 2 ? splitGroups(halves[1]) : [];
    if (left.includes("") || right.includes("")) return false;
    const all = [...left, ...right];
    const isHex = g => /^[0-9a-fA-F]{1,4}$/.test(g);
    let hasV4Tail = false;
    if (all.length > 0 && all[all.length - 1].includes(".")) {
        if (halves.length === 2 && right.length === 0) return false;
        if (!isIpv4(all[all.length - 1])) return false;
        hasV4Tail = true;
    }
    const hexGroups = hasV4Tail ? all.slice(0, -1) : all;
    if (!hexGroups.every(isHex)) return false;
    const units = hexGroups.length + (hasV4Tail ? 2 : 0);
    return halves.length === 2 ? units <= 7 : units === 8;
};

// 对齐 Concord proxy/warn.rs wireguard_dns：仅放行 IP 字面量（可带端口）与严格小写 udp:// / tcp://（或无 scheme），
// 拒绝域名（dns.test）、大写 scheme（UDP:// / TCP://）与加密协议，消除 remote-dns-resolve 跳过告警
const isUdpOrTcpDns = entry => {
    const raw = String(entry).trim();
    if (!raw) return false;
    let rest = raw;
    const schemeIdx = raw.indexOf("://");
    if (schemeIdx !== -1) {
        const scheme = raw.slice(0, schemeIdx);
        if (scheme !== "udp" && scheme !== "tcp") return false;
        rest = raw.slice(schemeIdx + 3);
    }
    rest = rest.split(/[#?/]/)[0];
    if (!rest) return false;
    if (rest.startsWith("[")) {
        const close = rest.indexOf("]");
        if (close === -1) return false;
        const host = rest.slice(1, close);
        if (!host.includes(":") || !isIp(host)) return false;
        const tail = rest.slice(close + 1);
        if (tail === "") return true;
        const portMatch = /^:(\d+)$/.exec(tail);
        return Boolean(portMatch && Number(portMatch[1]) <= 65535);
    }
    if (isIp(rest)) return true;
    const v4Port = /^([^:]+):(\d+)$/.exec(rest);
    return Boolean(v4Port && isIpv4(v4Port[1]) && Number(v4Port[2]) <= 65535);
};

// 节点准入：丢弃 Concord 会隔离/拒绝构建的节点，避免策略组引用后整组拒绝连接
const concordNodeSupported = proxy => {
    const type = String(proxy.type || "").toLowerCase();
    if (CONCORD_NODE_TYPE_DROP.has(type)) return false;
    if (CONCORD_NETWORK_DROP.has(String(proxy.network || "").toLowerCase())) {
        return false;
    }

    // download-settings 嵌套在 xhttp-opts 下（parse.rs xhttp_download），顶层并无此键
    const xhttp = isPlainObject(proxy["xhttp-opts"])
        ? proxy["xhttp-opts"]
        : {};
    const download = isPlainObject(xhttp["download-settings"])
        ? xhttp["download-settings"]
        : {};
    if (
        CONCORD_TLS_OPT_DROP.some(
            key => proxy[key] !== undefined || download[key] !== undefined
        )
    ) {
        return false;
    }

    if (type === "ss") {
        const plugin = String(proxy.plugin || "").toLowerCase();
        if (CONCORD_SS_PLUGIN_DROP.has(plugin)) return false;
        if (
            !CONCORD_SS_CIPHER_OK.has(
                String(proxy.cipher || "").toLowerCase()
            )
        ) {
            return false;
        }
    }

    // REALITY 以 public-key 非空为启用；内核仅允许 tcp/grpc/h2/http/xhttp，
    // ws 与 httpupgrade 构建时拒绝（proxy/src/link.rs）；空壳 reality-opts 不影响节点
    const reality = isPlainObject(proxy["reality-opts"])
        ? proxy["reality-opts"]
        : {};
    const network = String(proxy.network || "").toLowerCase();
    if (
        typeof reality["public-key"] === "string" &&
        reality["public-key"] !== "" &&
        (network === "ws" || network === "httpupgrade")
    ) {
        return false;
    }
    // Hysteria faketcp 不支持：内核取 obfs-protocol 优先、protocol 兜底
    if (type === "hysteria") {
        const proto = String(
            proxy["obfs-protocol"] || proxy.protocol || ""
        ).toLowerCase();
        if (proto === "faketcp") return false;
    }

    // hysteria2 realm（enable: true）与端口跳跃 ports、dialer-proxy 均互斥；
    // realm 未启用时两条限制都不生效（proxy/src/hysteria2/mod.rs）
    if (type === "hysteria2") {
        const realm = isPlainObject(proxy["realm-opts"])
            ? proxy["realm-opts"]
            : {};
        if (realm.enable === true) {
            if (String(proxy.ports || "").trim() !== "") return false;
            if (proxy["dialer-proxy"]) return false;
        }
    }

    // snell 构建期限制（proxy/src/snell/mod.rs validate）：
    // version 0 按 1、5 按 4 处理，仅接受归一化 1/2/3/4/6；v1/v2 不支持 UDP；
    // obfs-opts.mode 仅接受 ""/tls/http/shadow-tls/jls（严格小写，已在规范化阶段转小写）；
    // v6 PSK 须 12–255 字节、userkey 至多 255 字节，且拒绝 simple-obfs tls/http
    if (type === "snell") {
        const hasVersion =
            proxy.version !== undefined &&
            proxy.version !== null &&
            String(proxy.version).trim() !== "";
        const rawVersion = hasVersion ? Number(proxy.version) : 0;
        if (!Number.isInteger(rawVersion) || rawVersion < 0) return false;
        const version =
            rawVersion === 0 ? 1 : rawVersion === 5 ? 4 : rawVersion;
        if (
            version !== 1 &&
            version !== 2 &&
            version !== 3 &&
            version !== 4 &&
            version !== 6
        ) {
            return false;
        }
        const obfs = isPlainObject(proxy["obfs-opts"])
            ? proxy["obfs-opts"]
            : {};
        const obfsMode =
            obfs.mode === undefined || obfs.mode === null
                ? ""
                : typeof obfs.mode === "string"
                  ? obfs.mode.trim().toLowerCase()
                  : null;
        if (obfsMode === null || !CONCORD_SNELL_OBFS_OK.has(obfsMode)) {
            return false;
        }
        if ((version === 1 || version === 2) && proxy.udp === true) {
            return false;
        }
        if (version === 6) {
            const pskLen = utf8Bytes(String(proxy.psk || ""));
            if (pskLen < 12 || pskLen > 255) return false;
            if (utf8Bytes(String(proxy.userkey || "")) > 255) return false;
            if (obfsMode === "tls" || obfsMode === "http") return false;
        }
    }

    // shadowquic（proxy/src/shadowquic/mod.rs offers_version_one）：
    // 仅支持 QUIC v1；quic-versions 非空且不包含 v1（如仅 ["v2"]）或含未知版本会被拒绝构建
    if (type === "shadowquic" && proxy["quic-versions"] !== undefined) {
        const rawVersions = Array.isArray(proxy["quic-versions"])
            ? proxy["quic-versions"]
            : typeof proxy["quic-versions"] === "string"
              ? [proxy["quic-versions"]]
              : null;
        if (rawVersions === null) return false;
        if (rawVersions.length > 0) {
            let hasV1 = false;
            for (const item of rawVersions) {
                if (typeof item !== "string") return false;
                const norm = item.trim().toLowerCase().replace(/_/g, "-");
                if (
                    norm === "v1" ||
                    norm === "1" ||
                    norm === "rfc9000" ||
                    norm === "rfc-9000"
                ) {
                    hasV1 = true;
                } else if (
                    norm !== "v2" &&
                    norm !== "2" &&
                    norm !== "rfc9369" &&
                    norm !== "rfc-9369"
                ) {
                    return false;
                }
            }
            if (!hasV1) return false;
        }
    }

    return true;
};

// 折叠映射键名：ASCII 小写并将 "_" 转为 "-"（对齐 Concord lenient.rs Fields 折叠规则）
const foldKeys = obj => {
    if (!isPlainObject(obj)) return;
    Object.keys(obj).forEach(key => {
        const canonical = String(key).toLowerCase().replace(/_/g, "-");
        if (canonical === key) return;
        if (!(canonical in obj)) {
            obj[canonical] = obj[key];
        }
        delete obj[key];
    });
};

// 节点字段规范化：废弃字段迁移为等价新写法，Concord 忽略的字段删除
const concordNormalizeNode = proxy => {
    // 变体键归一：Concord 解析节点时折叠大写与 "_" -> "-"（lenient.rs），但脚本后续检查按连字符小写作匹配；
    // 先归一顶层及常见选项子对象键，避免 ws_path / client_fingerprint / reality_opts 等漏检
    foldKeys(proxy);
    [
        "xhttp-opts",
        "reality-opts",
        "realm-opts",
        "obfs-opts",
        "ss-opts",
        "plugin-opts",
        "ip-stack",
        "amnezia-wg-option"
    ].forEach(sub => {
        if (isPlainObject(proxy[sub])) foldKeys(proxy[sub]);
    });
    if (
        isPlainObject(proxy["xhttp-opts"]) &&
        isPlainObject(proxy["xhttp-opts"]["download-settings"])
    ) {
        foldKeys(proxy["xhttp-opts"]["download-settings"]);
    }

    if (typeof proxy.type === "string") proxy.type = proxy.type.toLowerCase();
    if (typeof proxy.plugin === "string") {
        proxy.plugin = proxy.plugin.toLowerCase();
    }
    // Concord ss/crypto.rs parse_method 区分大小写（仅认小写），大写加密名会导致节点被隔离
    if (proxy.type === "ss" && typeof proxy.cipher === "string") {
        proxy.cipher = proxy.cipher.toLowerCase();
    }
    if (
        proxy.type === "trojan" &&
        isPlainObject(proxy["ss-opts"]) &&
        typeof proxy["ss-opts"].method === "string"
    ) {
        proxy["ss-opts"].method = proxy["ss-opts"].method.toLowerCase();
    }

    // ws-path/ws-headers 为 mihomo 已废弃的字段：迁移为 ws-opts，保留功能
    if (
        proxy["ws-path"] !== undefined ||
        proxy["ws-headers"] !== undefined
    ) {
        const opts = isPlainObject(proxy["ws-opts"])
            ? proxy["ws-opts"]
            : {};
        if (proxy["ws-path"] !== undefined && opts.path === undefined) {
            opts.path = proxy["ws-path"];
        }
        if (
            proxy["ws-headers"] !== undefined &&
            opts.headers === undefined
        ) {
            opts.headers = proxy["ws-headers"];
        }
        proxy["ws-opts"] = opts;
        delete proxy["ws-path"];
        delete proxy["ws-headers"];
    }

    // 非 map 的 smux 无效，删除
    if ("smux" in proxy && !isPlainObject(proxy.smux)) delete proxy.smux;

    // 仅废弃的 chrome_* 下划线变体与 randomized 需规范化；chrome120 为 Concord 有效指纹，保留不动
    const normalizeFpField = target => {
        if (!isPlainObject(target)) return;
        const fp = target["client-fingerprint"];
        if (typeof fp !== "string") return;
        if (/^chrome_/i.test(fp)) target["client-fingerprint"] = "chrome";
        else if (fp.toLowerCase() === "randomized") {
            target["client-fingerprint"] = "random";
        }
    };
    normalizeFpField(proxy);

    // xhttp download-settings 内的指纹同样参与废弃名告警（proxy/warn.rs）；
    // ss 节点由顶层 client-fingerprint 控制（已在上方 normalizeFpField(proxy) 处理），plugin-opts 不含该字段
    const xhttpOpts = isPlainObject(proxy["xhttp-opts"])
        ? proxy["xhttp-opts"]
        : {};
    if (isPlainObject(xhttpOpts["download-settings"])) {
        normalizeFpField(xhttpOpts["download-settings"]);
    }

    // shadowquic：Concord 不恢复 JLS 会话，zero-rtt 触发忽略告警，静默删除
    if (proxy.type === "shadowquic") {
        delete proxy["zero-rtt"];
    }

    // snell：obfs-opts.mode 统一小写（snell/mod.rs 区分大小写）；mode/userkey 仅 v6 有效
    if (proxy.type === "snell") {
        if (
            isPlainObject(proxy["obfs-opts"]) &&
            typeof proxy["obfs-opts"].mode === "string"
        ) {
            proxy["obfs-opts"].mode = proxy["obfs-opts"].mode
                .trim()
                .toLowerCase();
        }
        if (Number(proxy.version) !== 6) {
            delete proxy.mode;
            delete proxy.userkey;
        }
    }

    // wireguard / masque / openvpn：ip-stack.congestion-controller: bbr3 回退 cubic，
    // 且 remote-dns-resolve 仅支持 UDP/TCP DNS，净化非 UDP/TCP 条目消除 proxy_option 告警
    if (CONCORD_TUN_PROXY_TYPES.has(proxy.type)) {
        const ipStack = proxy["ip-stack"];
        if (
            isPlainObject(ipStack) &&
            typeof ipStack["congestion-controller"] === "string" &&
            ipStack["congestion-controller"].trim().toLowerCase() === "bbr3"
        ) {
            ipStack["congestion-controller"] = "cubic";
        }
        if (typeof proxy.dns === "string") {
            if (!isUdpOrTcpDns(proxy.dns)) delete proxy.dns;
        } else if (Array.isArray(proxy.dns)) {
            const filteredDns = proxy.dns.filter(
                item => typeof item === "string" && isUdpOrTcpDns(item)
            );
            if (filteredDns.length > 0) proxy.dns = filteredDns;
            else delete proxy.dns;
        }
    }

    // amnezia v3 不应用的子键删除
    const amnezia = proxy["amnezia-wg-option"];
    if (isPlainObject(amnezia) && Number(amnezia.version) === 3) {
        CONCORD_AMNEZIA_DROP.forEach(key => delete amnezia[key]);
    }
};

// dialer-proxy 引用校验：先按改名表同步重定向，排除非出站内建名（含 GLOBAL）与悬空引用；
// 仅在 mesh.tailscale.enable === true 时放行 TAILSCALE；同步校正 ntp.dialer-proxy 与 mesh.tailscale.dialer-proxy（禁止指向 TAILSCALE）；
// 断开节点间成环及经自动组/策略组默认首项形成的直接或间接自环，保留非地区落地节点经 主代理 链式代理的合法用法
const concordFixDialers = (
    params,
    groups,
    proxyRenames = new Map(),
    tailscaleEnabled = false
) => {
    const proxies = params.proxies;
    proxies.forEach(proxy => {
        const target = proxy["dialer-proxy"];
        if (typeof target === "string" && proxyRenames.has(target)) {
            proxy["dialer-proxy"] = proxyRenames.get(target);
        }
    });

    const known = new Set([
        ...proxies.map(proxy => proxy.name),
        ...groups.map(group => group.name),
        ...[...BUILTIN_POLICIES].filter(isOutboundBuiltin),
        ...(tailscaleEnabled ? ["TAILSCALE"] : [])
    ]);
    proxies.forEach(proxy => {
        const target = proxy["dialer-proxy"];
        if (
            typeof target === "string" &&
            target !== "" &&
            !known.has(target)
        ) {
            delete proxy["dialer-proxy"];
        }
    });

    const sanitizeExternalDialer = (obj, forbidTailscale = false) => {
        if (!isPlainObject(obj)) return;
        Object.keys(obj).forEach(key => {
            if (key.toLowerCase().replace(/_/g, "-") !== "dialer-proxy") return;
            const raw = obj[key];
            if (typeof raw !== "string" || raw.trim() === "") {
                if (raw !== undefined && raw !== "") delete obj[key];
                return;
            }
            const trimmed = raw.trim();
            const resolved = proxyRenames.get(trimmed) || trimmed;
            if (
                (!forbidTailscale || resolved !== "TAILSCALE") &&
                known.has(resolved)
            ) {
                obj[key] = resolved;
            } else {
                delete obj[key];
            }
        });
    };

    sanitizeExternalDialer(params.ntp, false);
    if (isPlainObject(params.mesh)) {
        sanitizeExternalDialer(params.mesh.tailscale, true);
    }

    const byName = new Map(proxies.map(proxy => [proxy.name, proxy]));
    const groupByName = new Map(groups.map(group => [group.name, group]));
    const groupReachesAny = (startGroupName, targets) => {
        const start = groupByName.get(startGroupName);
        if (!start) return false;
        const direct = start.proxies || [];
        if (direct.some(member => targets.has(member))) return true;
        const queue = [];
        const visited = new Set([startGroupName]);
        if (start.type === "url-test" || start.type === "smart") {
            queue.push(...direct);
        } else if (direct.length > 0) {
            queue.push(direct[0]);
        }
        while (queue.length > 0) {
            const item = queue.shift();
            if (targets.has(item)) return true;
            const sub = groupByName.get(item);
            if (!sub || visited.has(item)) continue;
            visited.add(item);
            const subMembers = sub.proxies || [];
            if (sub.type === "url-test" || sub.type === "smart") {
                queue.push(...subMembers);
            } else if (subMembers.length > 0) {
                queue.push(subMembers[0]);
            }
        }
        return false;
    };

    proxies.forEach(proxy => {
        const path = [];
        const onPath = new Set();
        let cur = proxy.name;
        while (byName.has(cur)) {
            if (onPath.has(cur)) {
                for (let i = path.indexOf(cur); i < path.length; i++) {
                    delete byName.get(path[i])["dialer-proxy"];
                }
                break;
            }
            onPath.add(cur);
            path.push(cur);
            const next = byName.get(cur)["dialer-proxy"];
            if (typeof next !== "string" || next === "") break;
            if (!byName.has(next)) {
                if (groupReachesAny(next, onPath)) {
                    delete byName.get(cur)["dialer-proxy"];
                }
                break;
            }
            cur = next;
        }
    });
};

// listeners / tunnels 引用校验（listener/mod.rs check_refs & profile.rs Names::initial）：
// 指向不存在节点/组、GLOBAL（未显式定义时不入 names.known）或已删除 sub-rules 会导致整份配置拒载；
// 仅在 mesh.tailscale.enable === true 时放行 TAILSCALE；同步改名映射，清除悬空 proxy 与 rule 引用
const concordFixInbounds = (
    params,
    proxyRenames = new Map(),
    tailscaleEnabled = false
) => {
    const known = new Set([
        ...params.proxies.map(proxy => proxy.name),
        ...params["proxy-groups"].map(group => group.name),
        ...[...BUILTIN_POLICIES].filter(
            name => name !== "RULES" && name !== "GLOBAL"
        ),
        ...(tailscaleEnabled ? ["TAILSCALE"] : [])
    ]);

    const resolveProxy = name => {
        if (typeof name !== "string") return null;
        const trimmed = name.trim();
        if (trimmed === "") return null;
        const resolved = proxyRenames.get(trimmed) || trimmed;
        return known.has(resolved) ? resolved : null;
    };

    if (Array.isArray(params.listeners)) {
        params.listeners.forEach(listener => {
            if (!isPlainObject(listener)) return;
            Object.keys(listener).forEach(key => {
                const lower = key.toLowerCase();
                if (lower === "rule") {
                    // 脚本不生成且已删除 sub-rules，任何非空 rule 都会触发拒载
                    delete listener[key];
                } else if (lower === "proxy") {
                    const resolved = resolveProxy(listener[key]);
                    if (resolved) listener[key] = resolved;
                    else delete listener[key];
                }
            });
        });
    }

    if (Array.isArray(params.tunnels)) {
        params.tunnels = params.tunnels.map(item => {
            if (typeof item === "string") {
                const parts = item.split(",");
                if (parts.length === 4) {
                    const rawProxy = parts[3].trim();
                    if (rawProxy !== "") {
                        const resolved = resolveProxy(rawProxy);
                        if (resolved) {
                            parts[3] = resolved;
                            return parts.join(",");
                        }
                        return parts.slice(0, 3).join(",");
                    }
                }
                return item;
            }
            if (isPlainObject(item)) {
                Object.keys(item).forEach(key => {
                    if (key.toLowerCase() === "proxy") {
                        const resolved = resolveProxy(item[key]);
                        if (resolved) item[key] = resolved;
                        else delete item[key];
                    }
                });
            }
            return item;
        });
    }
};

// hosts 清洗：非法键/值、多值非全 IP、自映射、别名环会被 Concord 拒载或跳过。
// lan 值与指向已删条目的别名合法，保留
const concordCleanHosts = hosts => {
    const validKey = key =>
        key !== "" &&
        !key.startsWith(".") &&
        !key.endsWith(".") &&
        !/\s/.test(key);
    const itemsOf = value => {
        const list = Array.isArray(value) ? value : [value];
        if (
            list.length === 0 ||
            list.some(
                item =>
                    (typeof item !== "string" &&
                        typeof item !== "number" &&
                        typeof item !== "boolean") ||
                    String(item).trim() === ""
            )
        ) {
            return null;
        }
        return list.map(item => String(item).trim());
    };

    const deleted = new Set();
    const alias = new Map();
    const activeKeys = new Set();
    const lowerKeys = new Map();
    Object.keys(hosts).forEach(key => {
        const lower = key.toLowerCase();
        if (!lowerKeys.has(lower)) lowerKeys.set(lower, []);
        lowerKeys.get(lower).push(key);
    });

    Object.keys(hosts).forEach(key => {
        const lower = key.toLowerCase();
        const items = itemsOf(hosts[key]);
        if (
            !validKey(key) ||
            items === null ||
            (items.length > 1 && items.some(item => !isIp(item)))
        ) {
            deleted.add(key);
            return;
        }
        activeKeys.add(lower);
        if (items.length === 1) {
            const value = items[0];
            if (value === "lan" || isIp(value) || value.startsWith("script:")) {
                return;
            }
            if (value.includes(":") || value.toLowerCase() === lower) {
                deleted.add(key);
                if (
                    (lowerKeys.get(lower) || []).every(
                        origKey => origKey === key || deleted.has(origKey)
                    )
                ) {
                    activeKeys.delete(lower);
                }
                return;
            }
            alias.set(lower, value.toLowerCase());
        }
    });

    // 模拟 Concord hosts.rs 的 DomainTrie 查找顺序：精确匹配 → 单级 * 通配（精确段多者优先）→ 最长 +. 后缀通配
    const lookupHostKey = target => {
        if (activeKeys.has(target)) return target;
        const tLabels = target.split(".");
        let bestWild = null;
        let bestExact = -1;
        for (const k of activeKeys) {
            if (!k.includes("*") || k.startsWith("+.")) continue;
            const kLabels = k.split(".");
            if (kLabels.length !== tLabels.length) continue;
            let exact = 0;
            let matched = true;
            for (let i = 0; i < kLabels.length; i++) {
                if (kLabels[i] === tLabels[i]) exact++;
                else if (kLabels[i] !== "*") {
                    matched = false;
                    break;
                }
            }
            if (matched && exact > bestExact) {
                bestExact = exact;
                bestWild = k;
            }
        }
        if (bestWild !== null) return bestWild;
        for (let i = 0; i < tLabels.length; i++) {
            const candidate = "+." + tLabels.slice(i).join(".");
            if (activeKeys.has(candidate)) return candidate;
        }
        return undefined;
    };

    // 别名环检测（含 *. / +. 通配别名环，迭代至不动点避免删环后暴露新通配环；大小写重键全部同步删除）
    let removed;
    do {
        removed = false;
        alias.forEach((target, start) => {
            if (!activeKeys.has(start)) return;
            const chain = [start];
            const onChain = new Set([start]);
            let cur = lookupHostKey(target);
            while (cur !== undefined && activeKeys.has(cur)) {
                if (onChain.has(cur)) {
                    for (let i = chain.indexOf(cur); i < chain.length; i++) {
                        const k = chain[i];
                        (lowerKeys.get(k) || []).forEach(origKey =>
                            deleted.add(origKey)
                        );
                        activeKeys.delete(k);
                        removed = true;
                    }
                    break;
                }
                if (!alias.has(cur)) break;
                onChain.add(cur);
                chain.push(cur);
                cur = lookupHostKey(alias.get(cur));
            }
        });
    } while (removed);

    deleted.forEach(key => delete hosts[key]);
};

function main(params, profileName) {
    if (!params || typeof params !== "object") params = {};
    if (!Array.isArray(params.proxies)) params.proxies = [];

    // 内核要求节点名非空且唯一，空名或 name 非字符串会让整份配置启动失败，直接丢弃
    params.proxies = params.proxies.filter(
        proxy =>
            proxy &&
            typeof proxy.name === "string" &&
            proxy.name !== ""
    );

    // ── 字段净化：节点准入与规范化 ──
    // 先规范化再准入，变体键与大小写差异不会漏过检查；
    // 不支持的节点先行丢弃，后续地区统计、组生成与 DNS 引用校验自然将其排除
    params.proxies.forEach(concordNormalizeNode);
    params.proxies = params.proxies.filter(concordNodeSupported);

    // proxy-providers 订阅的节点在内核运行时才拉取，预处理脚本无法读取节点列表来生成地区组与过滤规则；
    // 不支持该形态，直接拒绝生成
    if (Object.keys(params["proxy-providers"] || {}).length > 0) {
        throw new Error(
            "[Concord_rule.js] 检测到 proxy-providers 订阅。本脚本需在预处理阶段读取节点列表以动态生成 23 地区组并过滤信息节点，不支持 proxy-providers 形态；请改用节点平铺订阅，或将订阅转换为标准 Clash 节点列表后导入。"
        );
    }

    // 记住面板手动选择与 fake-ip 缓存；订阅已设置的项以订阅为准，删除 Concord 不支持的 profile T2 死键
    params.profile = Object.assign(
        { "store-selected": true, "store-fake-ip": true },
        isPlainObject(params.profile) ? params.profile : {}
    );
    delete params.profile["smart-collector-size"];

    // 订阅原始 rule-providers 快照：判断 rule-set: 依赖是否确有定义，须在下方覆写前读取
    const subRuleProviders = isPlainObject(params["rule-providers"])
        ? Object.assign({}, params["rule-providers"])
        : {};

    const basicOptions = {
        "unified-delay": true,
        "tcp-concurrent": true,
        // 不匹配进程名：省掉每条连接的进程查找
        "find-process-mode": "off",
        // 全量规则均使用 .mrs rule-providers，显式关闭订阅可能开启的 Geo 数据库后台自动更新（Concord 无本地文件时也会调度下载）
        "geo-auto-update": false,
        // TCP 保活（秒）：平衡移动端电量与 NAT 会话活性，避免被中间网关静默重置
        "keep-alive-idle": 300,
        "keep-alive-interval": 30
    };
    // IPv6 默认开启；订阅显式关闭则尊重（纯 IPv4 下双栈重试与 AAAA fake-ip 有兼容问题）
    const ipv6Enabled = params.ipv6 !== false;
    params.ipv6 = ipv6Enabled;
    Object.assign(params, basicOptions);
    // Concord 将 global-client-fingerprint 归为 TOP_T2（忽略并告警），提前删除消除告警
    delete params["global-client-fingerprint"];

    params.sniffer = {
        enable: true,
        "force-dns-mapping": true,
        // 纯 IP 流量强制嗅探：应用绕过系统 DNS 直连 IP 时，从 TLS SNI / HTTP Host 还原域名参与分流，避免兜底误判
        "parse-pure-ip": true,
        "override-destination": true,
        sniff: {
            HTTP: {
                ports: [80, "8080-8880"]
            },
            TLS: {
                ports: [443, 8443]
            },
            QUIC: {
                ports: [443, 8443]
            }
        },
        "skip-domain": [
            // 仅豁免米家与 Apple Push（APNs）：Concord 对含空格的 "Mijia Cloud" 会在域名校验阶段直接跳过嗅探，
            // 保留该条目以与 Clash 配置保持兼容
            "Mijia Cloud",
            "+.push.apple.com"
        ]
    };

    // 节点名里的信息类关键词（剩余流量、到期时间、群链接等），这些不该单独成为可选节点
    const excludeFilter =
        "(?i)(剩余|官网|套餐|已用|到期|过期|重置|更新|刷新|订阅|通知|公告|本站|网址|客服|售后|教程|工单|续费|发布页|欢迎|Expir(e|y|ation)|Traffic|Reset|(可用|查询|超出|总)流量|流量([:：]|\\s*(可用|耗尽|不足|提醒|查询|统计|清零))|有效(期|至|时间)|时间[:：]|(最新|发布|永久|备用)(地址|域名)|(地址|域名)[:：]|(QQ|TG|Telegram|电报|微信|交流|官方|用户|备用|讨论|聊天|反馈|吹水|福利)\\s*群|(^|[^一-龥])群([:：|｜\\s]|$)|[加入进]群|群聊|群号|群组|群链接|(TG|Telegram|电报|官方|备用)\\s*频道|频道[:：]|加入(我们|TG|电报|频道|Telegram|QQ)|失联|防走丢|(^|[^A-Za-z0-9])(Renew(al|ed|s)?|\\d+\\s*Days?|(Data|Used|Left|Remain(ing)?|Quota)\\s*[:：\\s]*\\d+(\\.\\d+)?\\s*(MB|GB|TB)|\\d+(\\.\\d+)?\\s*(MB|GB|TB)\\s*/\\s*\\d+(\\.\\d+)?\\s*(MB|GB|TB))([^A-Za-z0-9]|$))";

    const QURE_ICON_BASE = `${CDN_PREFIX}/Koolson/Qure@master/IconSet/Color`;
    const qureIcon = name => `${QURE_ICON_BASE}/${name}`;
    // 组大图标 v2026.12.17-brand2（每组一个主要软件大图标：AI=ChatGPT/流媒体=Netflix/游戏=Steam/社交=Telegram/开发=GitHub，主代理地球/静态盾牌/兜底降落伞，无框透明底占满，深浅都清晰；256px WebP data URI，引用串随版本变化避免客户端图标缓存）
    const GROUP_ICONS = {
        ai: "data:image/webp;base64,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",
        streaming: "data:image/webp;base64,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",
        gaming: "data:image/webp;base64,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",
        social: "data:image/webp;base64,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",
        dev: "data:image/webp;base64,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",
        proxy: "data:image/webp;base64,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",
        static: "data:image/webp;base64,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",
        final: "data:image/webp;base64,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"
    };


    const FLAG_ICON_BASE =
        `${CDN_PREFIX}/open-assets-hub/country-flag-collection@645795fc97c0e90b57fd2796653b79428e2a5cec/circle/128`;
    const flagIcon = code => `${FLAG_ICON_BASE}/${code}.png`;

    // 地区表。regex、大小写敏感 codeRegex、大小写无关 codeExclude 及 excludeOtherRegions 仅在 JS 侧转换使用
    const regions = [
        {
            name: "🇦🇪 阿联酋",
            regex: "(?i)(阿联酋|阿聯酋|迪拜|杜拜|阿布扎比|阿布達比|🇦🇪|(^|[^A-Za-z])(UAE|AE)([^A-Za-z]|$)|Emirates|Dubai|Abu[ -]?Dhabi)",
            icon: flagIcon("ae")
        },
        {
            name: "🇦🇷 阿根廷",
            regex: "(?i)(阿根廷|布宜诺斯艾利斯|布宜諾斯艾利斯|🇦🇷|(^|[^A-Za-z0-9])ARG?([^A-Za-z]|$)|Argentina|Buenos[ -]?Aires)",
            icon: flagIcon("ar")
        },
        {
            name: "🇦🇺 澳大利亚",
            regex: "(?i)(澳大利亚|澳大利亞|澳洲|悉尼|雪梨|墨尔本|墨爾本|🇦🇺|(^|[^A-Za-z0-9])AUS?([^A-Za-z]|$)|Australia|Sydney|Melbourne|Brisbane|Perth|Adelaide)",
            icon: flagIcon("au")
        },
        {
            name: "🇧🇩 孟加拉",
            regex: "(?i)(孟加拉|孟加拉國|达卡|達卡|🇧🇩|(^|[^A-Za-z0-9])(BD|BGD)([^A-Za-z]|$)|Bangladesh|Dhaka)",
            icon: flagIcon("bd")
        },
        {
            name: "🇧🇷 巴西",
            regex: "(?i)(巴西|圣保罗|聖保羅|里约|里約|🇧🇷|(^|[^A-Za-z0-9])BRA?([^A-Za-z]|$)|Brazil|Brasil|(Sao|São)[ -]?Paulo|Rio[ -]?de[ -]?Janeiro|(^|[^A-Za-z0-9])Rio([^A-Za-z]|$))",
            icon: flagIcon("br")
        },
        {
            name: "🇨🇦 加拿大",
            regex: "(?i)(加拿大|多伦多|多倫多|温哥华|溫哥華|蒙特利尔|蒙特利爾|🇨🇦|(^|[^A-Za-z0-9])CAN([^A-Za-z]|$)|Canada|Toronto|Vancouver|Montreal|Calgary)",
            codeRegex: "(^|[^A-Za-z0-9])CA([^A-Za-z]|$)",
            codeExclude: "(?i)(美国|美國|美西|美东|美東|加州|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|硅谷|矽谷|圣克拉拉|聖克拉拉|🇺🇸|(^|[^A-Za-z])(USA?|SFO|LAX|SJC)([^A-Za-z]|$)|United[ -]?States|California|Los[ -]?Angeles|San[ -]?Jose|Silicon[ -]?Valley|Fremont|San[ -]?Francisco|Santa[ -]?Clara)",
            icon: flagIcon("ca")
        },
        {
            name: "🇩🇪 德国",
            regex: "(?i)(德国|德國|法兰克福|法蘭克福|柏林|慕尼黑|🇩🇪|(^|[^A-Za-z0-9])DEU([^A-Za-z]|$)|Germany|Frankfurt|Berlin|Munich|Düsseldorf|Dusseldorf|Nuremberg)",
            codeRegex: "(^|[^A-Za-z0-9])DE([^A-Za-z]|$)",
            codeExclude: "(?i)Rio[ -]?de[ -]?Janeiro",
            icon: flagIcon("de")
        },
        {
            name: "🇫🇷 法国",
            regex: "(?i)(法国|法國|巴黎|马赛|馬賽|里昂|🇫🇷|(^|[^A-Za-z0-9])FRA?([^A-Za-z]|$)|France|Paris|Marseille|Lyon)",
            icon: flagIcon("fr")
        },
        {
            name: "🇬🇧 英国",
            regex: "(?i)(英国|英國|伦敦|倫敦|曼彻斯特|曼徹斯特|🇬🇧|(^|[^A-Za-z0-9])(UK|GB|GBR)([^A-Za-z]|$)|United[ -]?Kingdom|England|London|Manchester|Edinburgh)",
            icon: flagIcon("gb")
        },
        {
            name: "🇭🇰 香港",
            regex: "(?i)(香港|九龙|九龍|🇭🇰|(^|[^A-Za-z])HKG?([^A-Za-z]|$)|Hong[ -]?Kong|Kowloon|Tsuen[ -]?Wan)",
            icon: flagIcon("hk")
        },
        {
            name: "🇮🇩 印尼",
            regex: "(?i)(印度尼西亚|印度尼西亞|印尼|雅加达|雅加達|🇮🇩|Indonesia|Jakarta|Surabaya|(^|[^A-Za-z0-9])IDN([^A-Za-z]|$))",
            codeRegex: "(^|[^A-Za-z0-9])ID([^A-Za-z:=：]|$)",
            codeExclude: "(?i)(Node|Server|Relay|Proxy|User|Client|Line|Group|Device|Account|Host)[ _-]+ID([^A-Za-z]|$)",
            icon: flagIcon("id")
        },
        {
            name: "🇮🇳 印度",
            regex: "(?i)(印度([^尼]|$)|新德里|孟买|孟買|班加罗尔|班加羅爾|🇮🇳|(^|[^A-Za-z0-9])India([^A-Za-z]|$)|Mumbai|(New[ -]?)?Delhi|Bangalore|Chennai|Hyderabad|(^|[^A-Za-z0-9])IND([^A-Za-z]|$))",
            codeRegex: "(^|[^A-Za-z0-9])IN([^A-Za-z]|$)",
            codeExclude: "(?i)(Relay|Direct|Made|Server|Node|Proxy|Fast)[ _-]+IN([^A-Za-z]|$)",
            icon: flagIcon("in")
        },
        {
            name: "🇯🇵 日本",
            regex: "(?i)(日本|东京|東京|大阪|名古屋|福冈|福岡|札幌|京都|🇯🇵|(^|[^A-Za-z])JPN?([^A-Za-z]|$)|Japan|Tokyo|Osaka|Narita|Haneda|Kyoto|Fukuoka|Nagoya|Sapporo)",
            icon: flagIcon("jp")
        },
        {
            name: "🇰🇷 韩国",
            regex: "(?i)(韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|🇰🇷|(^|[^A-Za-z0-9])(KR|KOR)([^A-Za-z]|$)|Korea|Seoul|Busan|Incheon|Chuncheon)",
            icon: flagIcon("kr")
        },
        {
            name: "🇲🇾 马来西亚",
            regex: "(?i)(马来西亚|馬來西亞|吉隆坡|🇲🇾|(^|[^A-Za-z0-9])MYS([^A-Za-z]|$)|Malaysia|Kuala[ -]?Lumpur|Johor[ -]?Bahru|Cyberjaya)",
            codeRegex: "(^|[^A-Za-z0-9])MY([^A-Za-z]|$)",
            icon: flagIcon("my")
        },
        {
            name: "🇳🇱 荷兰",
            regex: "(?i)(荷兰|荷蘭|阿姆斯特丹|鹿特丹|🇳🇱|(^|[^A-Za-z0-9])(NL|NLD)([^A-Za-z]|$)|Netherlands|Amsterdam|Rotterdam)",
            icon: flagIcon("nl")
        },
        {
            name: "🇵🇭 菲律宾",
            regex: "(?i)(菲律宾|菲律賓|马尼拉|馬尼拉|宿务|宿霧|🇵🇭|(^|[^A-Za-z0-9])PHL?([^A-Za-z]|$)|Philippines|Manila|Cebu)",
            icon: flagIcon("ph")
        },
        {
            name: "🇸🇬 新加坡",
            regex: "(?i)(新加坡|狮城|獅城|🇸🇬|(^|[^A-Za-z])SGP?([^A-Za-z]|$)|Singapore)",
            icon: flagIcon("sg")
        },
        {
            name: "🇹🇭 泰国",
            regex: "(?i)(泰国|泰國|曼谷|清迈|清邁|🇹🇭|Thailand|Bangkok|Pattaya|Chiang[ -]?Mai|(^|[^A-Za-z0-9])THA([^A-Za-z]|$))",
            codeRegex: "(^|[^A-Za-z0-9])TH([^A-Za-z]|$)",
            icon: flagIcon("th")
        },
        {
            name: "🇹🇷 土耳其",
            regex: "(?i)(土耳其|伊斯坦布尔|伊斯坦布爾|安卡拉|🇹🇷|(^|[^A-Za-z0-9])TUR([^A-Za-z]|$)|Turkey|T[üu]rk[iİı]ye|[Iİ]stanbul|Ankara)",
            // 大小写敏感：仅匹配大写 TR，并排除易与英文词冲突的大写未入表 ISO-2 国码（PT 豁免 禁/止/持 前缀防误杀 禁止PT/支持PT）
            codeRegex: "^(?!.*(?:(?:^|[^A-Za-z0-9])(?:NO|AT|IT|IS|BE)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z0-9禁止持])PT(?:[^A-Za-z]|$))).*(^|[^A-Za-z0-9])TR([^A-Za-z]|$)",
            // 结合 excludeOtherRegions: true 自动排除全部其余 22 个入表地区，此处仅维护常见未入表国家/城市/旗帜与无歧义 ISO 码
            codeExclude: "(?i)(瑞士|苏黎世|蘇黎世|日内瓦|日內瓦|瑞典|斯德哥尔摩|斯德哥爾摩|俄罗斯|俄羅斯|俄国|俄國|莫斯科|圣彼得堡|聖彼得堡|意大利|義大利|米兰|米蘭|罗马|羅馬|挪威|奥斯陆|奧斯陸|芬兰|芬蘭|赫尔辛基|赫爾辛基|波兰|波蘭|华沙|華沙|捷克|布拉格|奥地利|奧地利|维也纳|維也納|西班牙|马德里|馬德里|巴塞罗那|巴塞隆納|葡萄牙|里斯本|墨西哥|智利|南非|以色列|特拉维夫|特拉維夫|乌克兰|烏克蘭|基辅|基輔|爱尔兰|愛爾蘭|都柏林|卢森堡|盧森堡|罗马尼亚|羅馬尼亞|比利时|比利時|丹麦|丹麥|冰岛|冰島|匈牙利|希腊|希臘|保加利亚|保加利亞|新西兰|新西蘭|纽西兰|紐西蘭|哥伦比亚|哥倫比亞|秘鲁|秘魯|哈萨克斯坦|哈薩克斯坦|巴基斯坦|尼日利亚|尼日利亞|埃及|沙特|澳门|澳門|柬埔寨|🇨🇭|🇸🇪|🇷🇺|🇮🇹|🇳🇴|🇫🇮|🇵🇱|🇨🇿|🇦🇹|🇪🇸|🇵🇹|🇲🇽|🇨🇱|🇿🇦|🇮🇱|🇺🇦|🇮🇪|🇱🇺|🇷🇴|🇧🇪|🇩🇰|🇮🇸|🇭🇺|🇬🇷|🇧🇬|🇳🇿|🇨🇴|🇵🇪|🇰🇿|🇵🇰|🇳🇬|🇪🇬|🇸🇦|🇲🇴|🇰🇭|Switzerland|Z[üu]rich|Geneva|Sweden|Stockholm|Russia|Moscow|Italy|Milan|Rome|Norway|Oslo|Finland|Helsinki|Poland|Warsaw|Czech(ia)?|Prague|Austria|Vienna|Spain|Madrid|Barcelona|Portugal|Lisbon|Mexico|Chile|Santiago|South[ -]?Africa|Johannesburg|Israel|Tel[ -]?Aviv|Ukraine|Kyiv|Kiev|Ireland|Dublin|Luxembourg|Romania|Bucharest|Belgium|Brussels|Denmark|Copenhagen|Iceland|Reykjavik|Hungary|Budapest|Greece|Athens|Bulgaria|Sofia|New[ -]?Zealand|Auckland|Colombia|Peru|Kazakhstan|Pakistan|Nigeria|Egypt|Saudi|Macau|Macao|Cambodia|(^|[^A-Za-z0-9])(CH|CHE|SE|SWE|RU|RUS|ITA|NOR|FI|FIN|PL|POL|CZ|CZE|AUT|ES|ESP|PRT|MX|MEX|CL|CHL|ZA|ZAF|IL|ISR|UA|UKR|IE|IRL|LU|LUX|RO|ROU|BEL|DK|DNK|ISL|HU|HUN|GR|GRC|BG|BGR|NZ|NZL|COL|PER|KZ|KAZ|PK|PAK|NG|NGA|EG|EGY|SA|SAU|MO|MAC|KH|KHM)([^A-Za-z]|$))",
            excludeOtherRegions: true,
            icon: flagIcon("tr")
        },
        {
            name: "🇹🇼 台湾",
            regex: "(?i)(台湾|台灣|臺灣|台北|臺北|新北|台中|臺中|高雄|新竹|🇹🇼|(^|[^A-Za-z])TWN?([^A-Za-z]|$)|Taiwan|Taipei|Kaohsiung|Taichung|Hsinchu)",
            icon: flagIcon("tw")
        },
        {
            name: "🇺🇸 美国",
            regex: "(?i)(美国|美國|美西|美东|美東|加州|达拉斯|達拉斯|芝加哥|拉斯维加斯|拉斯維加斯|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|硅谷|矽谷|圣克拉拉|聖克拉拉|西雅图|西雅圖|纽约|紐約|波特兰|波特蘭|俄勒冈|俄勒岡|弗吉尼亚|弗吉尼亞|维吉尼亚|維吉尼亞|阿什本|🇺🇸|(^|[^A-Za-z])(USA?|SFO|LAX|SJC|NYC)([^A-Za-z]|$)|United[ -]?States|California|Los[ -]?Angeles|San[ -]?Jose|San[ -]?Francisco|Silicon[ -]?Valley|Santa[ -]?Clara|New[ -]?York|Seattle|Dallas|Chicago|Fremont|Phoenix|Denver|Atlanta|Miami|Las[ -]?Vegas|Portland|Oregon|Ashburn|Virginia|Houston|Newark)",
            icon: flagIcon("us")
        },
        {
            name: "🇻🇳 越南",
            regex: "(?i)(越南|河内|河內|胡志明|🇻🇳|(^|[^A-Za-z0-9])(VN|VNM)([^A-Za-z]|$)|Viet[ -]?Nam|Hanoi|Ho[ -]?Chi[ -]?Minh)",
            icon: flagIcon("vn")
        }
    ];

    const apps = [
        { name: "AI", test: "https://chatgpt.com/", icon: GROUP_ICONS.ai, prefer: "🇺🇸 美国" },
        { name: "流媒体", test: "https://www.netflix.com/", icon: GROUP_ICONS.streaming, prefer: "🇺🇸 美国" },
        { name: "游戏", test: "https://store.steampowered.com/", icon: GROUP_ICONS.gaming },
        { name: "社交", test: "https://api.telegram.org/", icon: GROUP_ICONS.social },
        { name: "开发", test: "https://api.github.com/", icon: GROUP_ICONS.dev }
    ];

    const OWN_GROUPS = [
        "主代理",
        "🌍 其他地区",
        "静态",
        "直连",
        "兜底",
        ...apps.map(app => app.name)
    ];

    // mesh.tailscale 仅在显式 enable: true 时才注册内建 TAILSCALE 出站（profile.rs:158）
    const tailscaleEnabled =
        isPlainObject(params.mesh) &&
        isPlainObject(params.mesh.tailscale) &&
        params.mesh.tailscale.enable === true;

    // 内核中节点与策略组共享同一命名空间，且要求节点名唯一：与自建组/地区组/内建 outbound（含 TAILSCALE）重名的节点、
    // 以及订阅内的重名节点，都会让内核启动直接报错，这里抢先改名。须在地区统计、PROXY_NAMES 收集与
    // 组生成前完成；改名后的节点名照常参与地区分类（如 "节点·US" 仍命中 US 正则的独立 token 条件）
    const RESERVED_NAMES = new Set([
        ...OWN_GROUPS,
        ...regions.map(region => region.name),
        ...BUILTIN_POLICIES,
        "TAILSCALE"
    ]);

    const usedProxyNames = new Set();
    const proxyRenames = new Map();

    params.proxies.forEach(proxy => {
        let name = proxy.name;
        const originalName = name;

        if (RESERVED_NAMES.has(name) || usedProxyNames.has(name)) {
            const reservedHit = RESERVED_NAMES.has(name);
            let candidate = name;
            let suffix = 0;

            do {
                suffix++;
                candidate = reservedHit
                    ? "节点·" + name + (suffix > 1 ? "·" + suffix : "")
                    : name + "·" + suffix;
            } while (
                RESERVED_NAMES.has(candidate) ||
                usedProxyNames.has(candidate)
            );

            name = candidate;
            proxy.name = name;
        }

        if (name !== originalName && !proxyRenames.has(originalName)) {
            proxyRenames.set(originalName, name);
        }

        usedProxyNames.add(name);
    });

    // 旧名仍被最终节点占用时不改写引用：此时旧名指向原节点而非被改名的副本
    const finalProxyNames = new Set(params.proxies.map(proxy => proxy.name));

    [...proxyRenames.keys()].forEach(oldName => {
        if (finalProxyNames.has(oldName)) proxyRenames.delete(oldName);
    });

    // 自然排序：名字中的连续数字段按数值比较，保证多位数序号排在个位数之后。
    // 排序结果经下方各组的显式 proxies 列表带入最终配置
    const naturalCompare = (a, b) => {
        const chunk = s => {
            const parts = [];
            // /g 正则的 exec 状态不跨调用共享
            const chunkRe = /(\d+)|(\D+)/g;
            let m;
            while ((m = chunkRe.exec(s)) !== null) {
                parts.push(m[1] !== undefined ? Number(m[1]) : m[2]);
            }
            return parts;
        };
        const pa = chunk(a), pb = chunk(b);
        for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
            const x = pa[i], y = pb[i];
            if (x === y) continue;
            if (typeof x === "number" && typeof y === "number") return x - y;
            return String(x) < String(y) ? -1 : 1;
        }
        return pa.length - pb.length;
    };

    params.proxies.sort((a, b) => naturalCompare(a.name, b.name));

    // 地区正则仅用于 JS 侧分类：按 (?i) 前缀决定是否忽略大小写（支持大小写敏感 codeRegex）
    const toJsRegex = goStyleRegex => {
        const ci = goStyleRegex.startsWith("(?i)");
        return new RegExp(
            ci ? goStyleRegex.slice(4) : goStyleRegex,
            ci ? "i" : ""
        );
    };

    const allProxies = params.proxies.filter(
        proxy =>
            proxy.type !== "direct" &&
            proxy.type !== "reject" &&
            proxy.type !== "dns" &&
            proxy.type !== "rematch"
    );
    const excludeRe = toJsRegex(excludeFilter);

    const usableProxies = allProxies.filter(
        proxy => !excludeRe.test(proxy.name)
    );
    const usableNames = usableProxies.map(proxy => proxy.name);

    const compiledRegions = regions.map(region => ({
        region,
        re: toJsRegex(region.regex),
        codeRe: region.codeRegex ? toJsRegex(region.codeRegex) : null,
        codeExcludeRe: region.codeExclude
            ? toJsRegex(region.codeExclude)
            : null
    }));
    const matchedByOtherRegion = new Set();
    const rawRegionMatches = new Map();

    // Pass 1：常规地区匹配，并记录已归属任一入表地区的节点（无论是否达建组下限）
    compiledRegions.forEach(item => {
        if (item.region.excludeOtherRegions) return;
        const matched = usableProxies
            .filter(
                proxy =>
                    item.re.test(proxy.name) ||
                    (item.codeRe &&
                        item.codeRe.test(proxy.name) &&
                        !(
                            item.codeExcludeRe &&
                            item.codeExcludeRe.test(proxy.name)
                        ))
            )
            .map(proxy => proxy.name);
        rawRegionMatches.set(item.region.name, matched);
        matched.forEach(name => matchedByOtherRegion.add(name));
    });

    // Pass 2：带 excludeOtherRegions 的地区（如 TR），codeRegex 自动排除已归属其他入表地区的节点
    compiledRegions.forEach(item => {
        if (!item.region.excludeOtherRegions) return;
        const matched = usableProxies
            .filter(
                proxy =>
                    item.re.test(proxy.name) ||
                    (item.codeRe &&
                        item.codeRe.test(proxy.name) &&
                        !matchedByOtherRegion.has(proxy.name) &&
                        !(
                            item.codeExcludeRe &&
                            item.codeExcludeRe.test(proxy.name)
                        ))
            )
            .map(proxy => proxy.name);
        rawRegionMatches.set(item.region.name, matched);
    });

    const minRegionNodes = Math.max(1, REGION_MIN_NODES);
    const regionNodeNames = new Map();
    const activeRegions = regions.filter(region => {
        const matched = rawRegionMatches.get(region.name) || [];
        if (matched.length >= minRegionNodes) {
            regionNodeNames.set(region.name, matched);
            return true;
        }

        return false;
    });

    const hasActiveRegions = activeRegions.length > 0;
    const activeRegionNames = activeRegions.map(region => region.name);

    // 其他地区：未进任何已建地区组的可用节点（单节点国家/未入表地区），单独成组不浪费
    const inActiveRegion = new Set(
        [...regionNodeNames.values()].flat()
    );
    const otherRegionNames = usableNames.filter(
        name => !inActiveRegion.has(name)
    );
    const hasOtherRegion = otherRegionNames.length > 0;
    const OTHER_REGION_GROUP = "🌍 其他地区";

    // ── 订阅 DNS 清洗 ──
    // 清洗指向已重建规则集/策略组的引用及 geosite/geoip，避免内核报错或额外下载 geo 文件

    // 取自实际会建组的 activeRegions，避免引用到节点不足未建组的地区（内核找不到目标组）
    const REGION_NAMES = new Set(
        hasOtherRegion
            ? [...activeRegionNames, OTHER_REGION_GROUP]
            : activeRegionNames
    );

    // 包含 type: direct 的命名出站（常用于指定网卡出口的 DNS 上游），排除 reject / dns / rematch
    const PROXY_NAMES = new Set(
        params.proxies
            .filter(
                proxy =>
                    proxy &&
                    proxy.name &&
                    proxy.type !== "reject" &&
                    proxy.type !== "dns" &&
                    proxy.type !== "rematch"
            )
            .map(proxy => proxy.name)
    );

    // 校验 DNS 条目尾部 "#目标"：合法整条保留，指向已删除对象则剥掉并补 #RULES；
    // TAILSCALE 仅在 mesh.tailscale.enable === true 时有效
    const refValid = ref =>
        BUILTIN_POLICIES.has(ref) ||
        (tailscaleEnabled && ref === "TAILSCALE") ||
        OWN_GROUPS.indexOf(ref) !== -1 ||
        REGION_NAMES.has(ref) ||
        PROXY_NAMES.has(ref);

    const subInterfaceName =
        typeof params["interface-name"] === "string"
            ? params["interface-name"].trim()
            : "";

    // 常见网卡名模式（Linux / macOS / BSD / Android / OpenWrt），避免误把网卡绑定（如 #en0 / #eth0）当成悬空策略组改写为 #RULES
    const INTERFACE_NAME_RE =
        /^(?:eth|en|em|igb|ix|re|vtnet|wlan|wifi|utun|tun|tap|wg|ppp|br|bond|vlan|docker|virbr|veth|rmnet_data|ccmni|pdp_ip|tailscale|lo)\d+(?:\.\d+)?$|^(?:en|wl)[opsx][a-z0-9]+(?:\.\d+)?$|^(?:br|pppoe)-[a-z0-9_-]+$|^zt[a-z0-9]+$|^lo$/i;

    const isInterfaceBinding = ref =>
        (subInterfaceName !== "" && ref === subInterfaceName) ||
        INTERFACE_NAME_RE.test(ref);

    const asPlainObject = value =>
        isPlainObject(value) ? value : {};

    const stringList = value => {
        if (value === undefined || value === null) return [];

        const list = Array.isArray(value) ? value : [value];

        return list
            .filter(item => typeof item === "string")
            .map(item => item.trim())
            .filter(Boolean);
    };

    const hasOwn = (object, key) =>
        Object.prototype.hasOwnProperty.call(object, key);

    // 拆分逗号分隔的 nameserver-policy / proxy-server-nameserver-policy 键，
    // 区分 domain、rule-set 与 geo（geosite/geoip），兼容 "rule-set:a,b" / "geosite:cn,private" 续接写法
    const parsePolicyKey = key => {
        const parts = String(key)
            .split(",")
            .map(part => part.trim())
            .filter(Boolean);
        const out = [];
        let activePrefix = null; // "rule-set" | "geo" | null

        for (const part of parts) {
            const rsMatch = /^rule-set:(.*)$/i.exec(part);
            if (rsMatch) {
                activePrefix = "rule-set";
                const name = rsMatch[1].trim();
                if (name) out.push({ kind: "rule-set", value: name });
                continue;
            }

            if (/^(geosite|geoip):/i.test(part)) {
                activePrefix = "geo";
                out.push({ kind: "geo", value: part });
                continue;
            }

            if (
                activePrefix === "rule-set" &&
                hasOwn(subRuleProviders, part)
            ) {
                out.push({ kind: "rule-set", value: part });
                continue;
            }

            // 裸标识符紧跟在 rule-set:/geosite:/geoip: 后视为同类续接；
            // 含域名特征字符（. / * / + / :）时结束续接，按独立域名模式处理（如 "rule-set:a,+.node.com"）
            if (activePrefix && !/[.*+:]/.test(part)) {
                out.push({ kind: activePrefix, value: part });
                continue;
            }

            activePrefix = null;
            out.push({ kind: "domain", value: part });
        }

        return out;
    };

    // 提取逗号多值键中的全部 rule-set 名称（支持 "rule-set:a,b"、"rule-set:a,+.node.com"、"+.node.com,rule-set:a"）
    const ruleSetNames = key =>
        parsePolicyKey(key)
            .filter(seg => seg.kind === "rule-set")
            .map(seg => seg.value);

    const mergePolicyEntry = (target, key, servers) => {
        if (!key || servers.length === 0) return;

        if (hasOwn(target, key)) {
            target[key] = [...new Set([...target[key], ...servers])];
        } else {
            target[key] = [...new Set(servers)];
        }
    };

    // 校验域名模式是否能通过 Concord DomainTrie::split_domain（crates/dns/src/trie.rs）：
    // 拒绝尾部点、空白、空标签（首个 "." 除外）、局部通配（time*.com / *a.com）、非首段 "+" 及裸通吃项
    const isValidConcordDomainPattern = (pattern, allowStar = false) => {
        if (typeof pattern !== "string" || pattern.length === 0) return false;
        if (/\s/.test(pattern) || pattern.endsWith(".")) return false;
        if (pattern === "*") return allowStar;
        if (pattern === "+" || pattern === "+." || pattern === ".") {
            return false;
        }
        const labels = pattern.split(".");
        if (labels.slice(1).some(label => label === "")) return false;
        for (let i = 0; i < labels.length; i++) {
            const label = labels[i];
            if (label.includes("+")) {
                if (label !== "+" || i !== 0 || labels.length === 1) {
                    return false;
                }
            }
            if (label.includes("*") && label !== "*") return false;
        }
        return labels.some(
            label => label !== "" && label !== "+" && label !== "*"
        );
    };

    // 将通过 DomainTrie 校验的黑名单域名模式转换为 Concord fake-ip-filter-mode: rule 规则
    const domainPatternToFilterRules = pattern => {
        if (pattern.startsWith("+.")) {
            const rest = pattern.slice(2);
            if (!rest.includes("*")) {
                return [`DOMAIN-SUFFIX,${rest},real-ip`];
            }
            return [
                `DOMAIN-WILDCARD,${rest},real-ip`,
                `DOMAIN-WILDCARD,*.${rest},real-ip`
            ];
        }
        if (pattern.startsWith(".")) {
            return [`DOMAIN-WILDCARD,*.${pattern.slice(1)},real-ip`];
        }
        if (pattern.includes("*")) {
            return [`DOMAIN-WILDCARD,${pattern},real-ip`];
        }
        return [`DOMAIN,${pattern},real-ip`];
    };

    // 清洗订阅已为 fake-ip-filter-mode: rule 时的单条规则（仅保留安全的纯域名规则）
    const sanitizeSubFilterRule = line => {
        const parts = String(line)
            .split(",")
            .map(part => part.trim());
        if (parts.length !== 3) return null;
        const type = parts[0].toUpperCase();
        const payload = parts[1];
        const action = parts[2].toLowerCase();
        if (action !== "real-ip" && action !== "fake-ip") return null;
        if (payload === "" || /\s/.test(payload)) return null;
        if (type === "DOMAIN" || type === "DOMAIN-SUFFIX") {
            if (
                payload.includes("*") ||
                payload.includes("+") ||
                payload.startsWith(".") ||
                !isValidConcordDomainPattern(payload)
            ) {
                return null;
            }
            return `${type},${payload},${action}`;
        }
        if (type === "DOMAIN-KEYWORD") {
            return `${type},${payload},${action}`;
        }
        if (type === "DOMAIN-WILDCARD") {
            if (
                payload.includes("+") ||
                !isValidConcordDomainPattern(payload)
            ) {
                return null;
            }
            return `${type},${payload},${action}`;
        }
        return null;
    };

    // 特殊内建 DNS 协议不走代理路由，无需补 #RULES
    const isSpecialDnsScheme = s =>
        /^(system|rcode|dhcp):\/\//i.test(s) ||
        s.toLowerCase() === "system";

    // mihomo / Concord 常见裸布尔 DNS 参数（不含 "="）：内核将无 "=" 段按代理/网卡名解析，
    // 须归一化为 `${flag}=true`（respect-rules 转 #RULES 或剥离，Concord 未用的 no-ecs 直接剥离）
    // 注：name-cert-verify 为证书校验域名字符串参数，非布尔开关，不列入此表
    const BARE_DNS_FLAGS = new Set([
        "h3",
        "ecs-override",
        "skip-cert-verify",
        "disable-ipv4",
        "disable-ipv6",
        "respect-rules",
        "no-ecs"
    ]);
    const isBareDnsFlag = part => {
        const lower = part.toLowerCase();
        return (
            BARE_DNS_FLAGS.has(lower) ||
            /^disable-qtype-\d+$/i.test(lower)
        );
    };
    const decodeFragmentPart = part => {
        try {
            return decodeURIComponent(part);
        } catch {
            return part;
        }
    };

    // # 后按 "&" 分段：含 "=" 参数原样保留，已知裸布尔标志归一化为 `${flag}=true`（respect-rules 转 #RULES、no-ecs 剥离）；
    // 其余段经百分号解码并优先查改名表后校验；目标全部失效、或原订阅/条目含 respect-rules 且无有效目标时补 #RULES
    const stripDanglingRef = (entry, respectRules = false) => {
        const s = String(entry).trim();
        const hash = s.indexOf("#");

        if (hash === -1) {
            return respectRules && !isSpecialDnsScheme(s)
                ? s + "#RULES"
                : s;
        }

        const base = s.slice(0, hash);
        const rawParts = s
            .slice(hash + 1)
            .split("&")
            .map(part => part.trim())
            .filter(Boolean);

        const paramParts = [];
        const targetParts = [];
        let hasRespectRulesFlag = false;
        rawParts.forEach(part => {
            const decoded = decodeFragmentPart(part);
            if (decoded.includes("=")) {
                paramParts.push(part);
            } else if (isBareDnsFlag(decoded)) {
                const lower = decoded.toLowerCase();
                if (lower === "respect-rules") {
                    hasRespectRulesFlag = true;
                } else if (lower !== "no-ecs") {
                    paramParts.push(lower + "=true");
                }
            } else {
                targetParts.push({ raw: part, decoded });
            }
        });

        const validTargets = [];
        targetParts.forEach(({ raw, decoded }) => {
            const renamed = proxyRenames.get(decoded);
            const resolved = renamed || decoded;
            if (refValid(resolved) || isInterfaceBinding(decoded)) {
                validTargets.push(
                    renamed
                        ? renamed
                              .replace(/%/g, "%25")
                              .replace(/&/g, "%26")
                              .replace(/#/g, "%23")
                        : raw
                );
            }
        });

        const needRulesFallback =
            !isSpecialDnsScheme(base) &&
            validTargets.length === 0 &&
            (targetParts.length > 0 || respectRules || hasRespectRulesFlag);

        const finalTargets = needRulesFallback ? ["RULES"] : validTargets;
        const finalParts = [...finalTargets, ...paramParts];

        return finalParts.length > 0
            ? base + "#" + finalParts.join("&")
            : base;
    };

    // 节点解析 DNS 不得经代理/策略组或 respect-rules 出站，否则形成"需要节点才能解析节点"的循环；
    // 保留传输参数与网卡绑定，非路由裸布尔标志归一化为 `${flag}=true`（剥离 respect-rules 与 no-ecs）
    const stripProxyRefs = entry => {
        const s = String(entry).trim();
        const hash = s.indexOf("#");

        if (hash === -1) return s;

        const kept = [];
        s.slice(hash + 1)
            .split("&")
            .map(part => part.trim())
            .forEach(part => {
                if (part === "") return;
                const decoded = decodeFragmentPart(part);
                if (decoded.includes("=") || isInterfaceBinding(decoded)) {
                    kept.push(part);
                } else if (isBareDnsFlag(decoded)) {
                    const lower = decoded.toLowerCase();
                    if (lower !== "respect-rules" && lower !== "no-ecs") {
                        kept.push(lower + "=true");
                    }
                }
            });

        return kept.length > 0
            ? s.slice(0, hash) + "#" + kept.join("&")
            : s.slice(0, hash);
    };

    const stripProxyRefsPolicy = policy => {
        const out = {};

        for (const key of Object.keys(policy)) {
            const cleaned = stringList(policy[key]).map(stripProxyRefs);
            if (cleaned.length > 0) out[key] = [...new Set(cleaned)];
        }

        return out;
    };

    // ── 读取订阅 DNS ──
    // 不可迁移字段静默丢弃、以脚本配置为准；读取异常则整段放弃订阅 DNS（见下方 catch）
    const deriveSubDNS = rawDNS => {
        const subDNS = isPlainObject(rawDNS) ? rawDNS : {};
        const subRespectRules = subDNS["respect-rules"] === true;
        const hasFallbackComplexity =
            subDNS.fallback !== undefined ||
            subDNS["fallback-filter"] !== undefined;

        const cleanWithRules = item =>
            stripDanglingRef(item, subRespectRules);

        const subPSN = stringList(
            subDNS["proxy-server-nameserver"]
        ).map(stripProxyRefs);

        const subNS = stringList(subDNS.nameserver).map(
            cleanWithRules
        );

        // fake-ip-filter 继承并转换为 rule 模式条目：
        // - 缺省/blacklist：过滤 rule-set/geosite/geoip 与不合法 DomainTrie 模式，再转 DOMAIN/DOMAIN-SUFFIX/DOMAIN-WILDCARD
        // - rule：仅保留安全的纯域名规则（剔除 RULE-SET/GEOSITE/MATCH/IP 等）
        // - whitelist：语义相反，放弃继承
        const modeRaw = subDNS["fake-ip-filter-mode"];
        const mode =
            typeof modeRaw === "string"
                ? modeRaw.trim().toLowerCase()
                : "";

        let subFilterRules = [];
        if (mode === "" || mode === "blacklist") {
            stringList(subDNS["fake-ip-filter"]).forEach(item => {
                if (/^(rule-set|geosite|geoip):/i.test(item)) return;
                if (!isValidConcordDomainPattern(item)) return;
                subFilterRules.push(...domainPatternToFilterRules(item));
            });
        } else if (mode === "rule") {
            stringList(subDNS["fake-ip-filter"]).forEach(line => {
                const rule = sanitizeSubFilterRule(line);
                if (rule) subFilterRules.push(rule);
            });
        }

        // 逐键清洗 nameserver-policy：按逗号分段解析，剔除 rule-set:/geosite:/geoip:、通吃键与非法 DomainTrie 模式，
        // 规范化后重名键自动合并服务器列表
        const rawSubPolicy = asPlainObject(subDNS["nameserver-policy"]);
        const subPolicy = {};
        for (const key of Object.keys(rawSubPolicy)) {
            const cleanedServers = stringList(rawSubPolicy[key]).map(
                cleanWithRules
            );
            if (cleanedServers.length === 0) continue;

            const keptDomains = parsePolicyKey(key)
                .filter(
                    seg =>
                        seg.kind === "domain" &&
                        isValidConcordDomainPattern(seg.value)
                )
                .map(seg => seg.value);

            if (keptDomains.length === 0) continue;

            mergePolicyEntry(subPolicy, keptDomains.join(","), cleanedServers);
        }

        // ── 清洗 proxy-server-nameserver-policy ──
        // 键：按逗号分段解析；geosite:/geoip: 与非法 DomainTrie 丢弃；rule-set: 仅在订阅原始 rule-providers 有定义时保留并搬运；
        // 混合键拆分输出（域名段与 rule-set: 段独立），重名键合并；允许 "*"，拒绝 Concord DomainTrie 硬报错的 "+" / "+."
        const rawPSNPolicy = asPlainObject(
            subDNS["proxy-server-nameserver-policy"]
        );

        const subPSNPolicy = {};
        const carriedRuleProviders = {};

        for (const key of Object.keys(rawPSNPolicy)) {
            const cleanedServers = stringList(rawPSNPolicy[key]).map(
                stripProxyRefs
            );
            if (cleanedServers.length === 0) continue;

            const segments = parsePolicyKey(key);
            const domainSegs = [];
            const validRSNames = [];

            for (const seg of segments) {
                if (seg.kind === "geo") continue;

                if (seg.kind === "rule-set") {
                    if (hasOwn(subRuleProviders, seg.value)) {
                        carriedRuleProviders[seg.value] =
                            subRuleProviders[seg.value];
                        if (validRSNames.indexOf(seg.value) === -1) {
                            validRSNames.push(seg.value);
                        }
                    }
                    continue;
                }

                if (isValidConcordDomainPattern(seg.value, true)) {
                    domainSegs.push(seg.value);
                }
            }

            if (domainSegs.length > 0) {
                mergePolicyEntry(
                    subPSNPolicy,
                    domainSegs.join(","),
                    cleanedServers
                );
            }
            if (validRSNames.length > 0) {
                mergePolicyEntry(
                    subPSNPolicy,
                    "rule-set:" + validRSNames.join(","),
                    cleanedServers
                );
            }
        }

        let proxyServerNameserver;
        let proxyServerNameserverPolicy;

        if (subPSN.length > 0) {
            // 机场显式设置节点 DNS 时独占使用，不混入公共 DNS
            proxyServerNameserver = [...new Set(subPSN)];
            proxyServerNameserverPolicy = subPSNPolicy;
        } else {
            // 节点 policy 视为未设置：收集的旧 rule-set 依赖一并放弃，否则并入的 provider 无人引用、凭空下载
            for (const key of Object.keys(carriedRuleProviders)) {
                delete carriedRuleProviders[key];
            }

            // 未显式设置节点 DNS 时，以普通解析策略为迁移来源
            if (hasFallbackComplexity) {
                // fallback 无法在单一列表等价表达，忽略；节点解析直接用国内 DoH
                proxyServerNameserver = [...CN_DNS_DOH];
                proxyServerNameserverPolicy = undefined;
            } else if (
                subNS.length > 0 ||
                Object.keys(subPolicy).length > 0
            ) {
                // 按原优先关系迁入（policy 优先于 nameserver；默认不继承订阅 nameserver，仅 INHERIT_SUB_DNS 开启时继承）
                proxyServerNameserver =
                    INHERIT_SUB_DNS && subNS.length > 0
                        ? [...new Set(subNS.map(stripProxyRefs))]
                        : [...CN_DNS_DOH];

                proxyServerNameserverPolicy =
                    Object.keys(subPolicy).length > 0
                        ? stripProxyRefsPolicy(subPolicy)
                        : undefined;
            } else {
                // 无可继承信息，用默认公共 DNS
                proxyServerNameserver = [...CN_DNS_DOH];
                proxyServerNameserverPolicy = undefined;
            }
        }

        return {
            subDNS,
            subNS,
            subPolicy,
            subFilterRules,
            hasFallbackComplexity,
            carriedRuleProviders,
            proxyServerNameserver,
            proxyServerNameserverPolicy
        };
    };

    let dnsInfo;

    try {
        const rawDNS = params.dns;

        if (
            rawDNS !== undefined &&
            rawDNS !== null &&
            !isPlainObject(rawDNS)
        ) {
            throw new Error("dns 字段不是对象");
        }

        dnsInfo = deriveSubDNS(rawDNS);
    } catch (error) {
        warnLog(
            "[Concord_rule.js] 读取订阅 DNS 时出错（" +
                (error && error.message
                    ? error.message
                    : String(error)) +
                "），已放弃订阅 DNS，改用脚本默认配置。"
        );

        dnsInfo = deriveSubDNS(null);
    }

    const {
        subDNS,
        subNS,
        subPolicy,
        subFilterRules,
        hasFallbackComplexity,
        carriedRuleProviders,
        proxyServerNameserver,
        proxyServerNameserverPolicy
    } = dnsInfo;

    // DNS 层 IPv6：顶层关闭 IPv6 时同步关闭（避免 ipv6: false 与 dns.ipv6: true / fake-ip-range6 冲突）；否则订阅显式关闭则尊重
    const dnsIPv6 = ipv6Enabled && subDNS.ipv6 !== false;

    params.dns = {
        enable: true,
        // 固定回环 + 非特权端口：订阅常见 0.0.0.0:53，被系统 DNS 占住或在非 root 环境绑定会触发 Permission denied (os error 13)；
        // 要给局域网设备当 DNS 用时改这一行并自行确认端口与防火墙
        listen: "127.0.0.1:1053",
        ipv6: dnsIPv6,
        ...(subDNS["append-system"] === false
            ? { "append-system": false }
            : {}),
        "prefer-h3": PREFER_H3,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        // IPv6 fake-ip 段（仅 DNS 启用 IPv6 时输出）：沿用官方文档示例的 RFC 4193 ULA 私有子网（低碰撞随机前缀），
        // 避免与常见局域网 ULA 网段冲突
        ...(dnsIPv6
            ? { "fake-ip-range6": "fdfe:dcba:9876::/64" }
            : {}),
        "cache-algorithm": "arc",
        "fake-ip-filter-mode": "rule",
        "use-hosts":
            typeof subDNS["use-hosts"] === "boolean"
                ? subDNS["use-hosts"]
                : true,
        "use-system-hosts":
            typeof subDNS["use-system-hosts"] === "boolean"
                ? subDNS["use-system-hosts"]
                : true,
        // 规则模式按序匹配：
        // 1) ads-domain 最先放行 real-ip，确保命中 nameserver-policy 的 rcode://name_error 直接拒答（防被下方 apple/google/microsoft fake-ip 遮蔽）
        // 2) 局域网（含 .home）、Captive Portal/NCSI、运营商认证、LANCache/游戏平台、NTP、STUN 刚需与订阅合法条目置顶
        // 3) Apple / Google / Microsoft / AI 优先 fake-ip，避免其国内 CDN 域名被后续 cn-domain 截走 real-ip
        // 4) private-domain / cn-domain 兜底 real-ip，其余一律 fake-ip
        "fake-ip-filter": [
            ...new Set([
                "RULE-SET,ads-domain,real-ip",
                "DOMAIN-SUFFIX,lan,real-ip",
                "DOMAIN-SUFFIX,local,real-ip",
                "DOMAIN-SUFFIX,home,real-ip",
                "DOMAIN-SUFFIX,home.arpa,real-ip",
                "DOMAIN,captive.apple.com,real-ip",
                "DOMAIN-SUFFIX,msftconnecttest.com,real-ip",
                "DOMAIN-SUFFIX,msftncsi.com,real-ip",
                "DOMAIN,localhost.ptlogin2.qq.com,real-ip",
                "DOMAIN,localhost.sec.qq.com,real-ip",
                "DOMAIN,localhost.work.weixin.qq.com,real-ip",
                "DOMAIN-SUFFIX,cmpassport.com,real-ip",
                "DOMAIN,id6.me,real-ip",
                "DOMAIN-SUFFIX,10099.com.cn,real-ip",
                "DOMAIN-SUFFIX,3gppnetwork.org,real-ip",
                "DOMAIN-SUFFIX,steamcontent.com,real-ip",
                "DOMAIN-SUFFIX,battle.net,real-ip",
                "DOMAIN-SUFFIX,ntp.org,real-ip",
                "DOMAIN-SUFFIX,xboxlive.com,real-ip",
                "DOMAIN-SUFFIX,playstation.net,real-ip",
                "DOMAIN-SUFFIX,xbox.com,real-ip",
                "DOMAIN,xbox.ipv6.microsoft.com,real-ip",
                "DOMAIN-SUFFIX,srv.nintendo.net,real-ip",
                "DOMAIN,time.windows.com,real-ip",
                "DOMAIN,time.apple.com,real-ip",
                "DOMAIN,time.asia.apple.com,real-ip",
                "DOMAIN,time.android.com,real-ip",
                "DOMAIN,time.nist.gov,real-ip",
                "DOMAIN,ntp.aliyun.com,real-ip",
                "DOMAIN,ntp.tencent.com,real-ip",
                "DOMAIN,ntp.ntsc.ac.cn,real-ip",
                // STUN 通配：Concord DOMAIN-WILDCARD 的 * 支持跨级匹配，覆盖所有含 stun 段的域名
                "DOMAIN-WILDCARD,stun.*,real-ip",
                "DOMAIN-WILDCARD,*.stun.*,real-ip",
                ...subFilterRules,
                "RULE-SET,apple-domain,fake-ip",
                "RULE-SET,google-domain,fake-ip",
                "RULE-SET,microsoft-domain,fake-ip",
                "RULE-SET,ai-domain,fake-ip",
                "RULE-SET,private-domain,real-ip",
                "RULE-SET,cn-domain,real-ip",
                "MATCH,fake-ip"
            ])
        ],
        // 引导 DNS：仅解析其它 DoH 服务器域名；明文 IP 最快且不依赖证书校验（时钟不准时 DoT 证书校验会失败）
        "default-nameserver": [...CN_DNS_PLAIN],
        "proxy-server-nameserver": proxyServerNameserver,
        ...(proxyServerNameserverPolicy &&
        Object.keys(proxyServerNameserverPolicy).length > 0
            ? {
                  "proxy-server-nameserver-policy":
                      proxyServerNameserverPolicy
              }
            : {}),
        // 默认锁定脚本内置海外代理 DoH 防泄漏；仅在开启 INHERIT_SUB_DNS 且订阅无 fallback 时继承订阅 nameserver
        nameserver:
            INHERIT_SUB_DNS && !hasFallbackComplexity && subNS.length > 0
                ? [...new Set(subNS)]
                : [
                      "https://1.1.1.1/dns-query#主代理",
                      "https://8.8.8.8/dns-query#主代理"
                  ],
        // DIRECT 命中且未被 policy 覆盖的域名用国内明文 DNS；DoH 在部分环境会反复回退 default-nameserver，拖高延迟
        "direct-nameserver": [...CN_DNS_PLAIN],
        // true：DIRECT 命中域名先走 nameserver-policy，未被覆盖才落到 direct-nameserver
        "direct-nameserver-follow-policy": true,
        // subPolicy 放前：不同名键保留，同名键被下方脚本策略覆盖；
        // 顺序：广告拒答 → 本地/Portal/LANCache 走 system:// → 国内外 NTP 走明文 IP（防时钟偏移 TLS 死锁）→ 国内域名走 IP-DoH
        "nameserver-policy": Object.assign({}, subPolicy, {
            "rule-set:ads-domain": ["rcode://name_error"],
            "rule-set:private-domain": ["system://"],
            "+.home": ["system://"],
            "captive.apple.com": ["system://"],
            "+.msftconnecttest.com": ["system://"],
            "+.msftncsi.com": ["system://"],
            "lancache.steamcontent.com": ["system://"],
            "+.ntp.org": [...CN_DNS_PLAIN],
            "time.windows.com": [...CN_DNS_PLAIN],
            "time.apple.com": [...CN_DNS_PLAIN],
            "time.asia.apple.com": [...CN_DNS_PLAIN],
            "time.android.com": [...CN_DNS_PLAIN],
            "time.nist.gov": [...CN_DNS_PLAIN],
            "ntp.aliyun.com": [...CN_DNS_PLAIN],
            "ntp.tencent.com": [...CN_DNS_PLAIN],
            "ntp.ntsc.ac.cn": [...CN_DNS_PLAIN],
            "rule-set:cn-domain": [...CN_DNS_DOH]
        })
    };

    // hosts 位于顶层而非 dns 下；若订阅误放在 dns.hosts，迁回顶层（顶层已有同名键优先）
    if (isPlainObject(subDNS.hosts) && Object.keys(subDNS.hosts).length > 0) {
        params.hosts = Object.assign(
            {},
            subDNS.hosts,
            isPlainObject(params.hosts) ? params.hosts : {}
        );
    }

    // 远程规则集：MetaCubeX 官方拆分库，全 mrs
    const RS_BASE = `${CDN_PREFIX}/MetaCubeX/meta-rules-dat@meta/geo`;

    const domainProvider = name => ({
        type: "http",
        behavior: "domain",
        format: "mrs",
        url: `${RS_BASE}/geosite/${name}.mrs`,
        path: `./ruleset/geosite-${name}.mrs`,
        interval: RS_INTERVAL
    });

    const ipProvider = name => ({
        type: "http",
        behavior: "ipcidr",
        format: "mrs",
        url: `${RS_BASE}/geoip/${name}.mrs`,
        path: `./ruleset/geoip-${name}.mrs`,
        interval: RS_INTERVAL
    });

    // 引用名 → 官方分类名
    const DOMAIN_SETS = {
        "private-domain": "private",
        "synology-domain": "synology",
        "youtube-domain": "youtube",
        "twitter-domain": "twitter",
        "tiktok-domain": "tiktok",
        "telegram-domain": "telegram",
        "github-domain": "github",
        "ai-domain": "category-ai-!cn",
        "netflix-domain": "netflix",
        "disney-domain": "disney",
        "primevideo-domain": "primevideo",
        "appletv-domain": "apple-tvplus",
        "hbo-domain": "hbo",
        "spotify-domain": "spotify",
        "steam-domain": "steam",
        "paypal-domain": "paypal",
        "google-domain": "google",
        "apple-domain": "apple",
        "microsoft-domain": "microsoft",
        "proxy-domain": "geolocation-!cn",
        "cn-domain": "cn"
    };

    const IP_SETS = {
        "private-ip": "private",
        "telegram-ip": "telegram",
        "cn-ip": "cn"
    };

    // 清空重建；必要的旧依赖由下方 carriedRuleProviders 搬运
    params["rule-providers"] = {};

    Object.keys(DOMAIN_SETS).forEach(key => {
        params["rule-providers"][key] = domainProvider(DOMAIN_SETS[key]);
    });

    Object.keys(IP_SETS).forEach(key => {
        params["rule-providers"][key] = ipProvider(IP_SETS[key]);
    });

    // 广告域名拦截规则（TG-Twilight/AWAvenue-Ads-Rule，低误杀、轻量 .mrs）
    params["rule-providers"]["ads-domain"] = {
        type: "http",
        behavior: "domain",
        format: "mrs",
        url: `${CDN_PREFIX}/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.mrs`,
        path: "./ruleset/ads-domain.mrs",
        interval: RS_INTERVAL
    };

    const renamedRS = {};

    // 并入必要的旧 rule-set 依赖；与自建同名时改名 sub-<原名>（冲突加序号），并同步改写 policy 键
    // type: file 指向订阅方本地文件，搬运会令内核启动报错，连同 policy 中的引用一并丢弃
    const droppedCarriedRS = new Set();

    Object.keys(carriedRuleProviders).forEach(name => {
        const provider = carriedRuleProviders[name];

        if (!isPlainObject(provider) || provider.type === "file") {
            droppedCarriedRS.add(name);
            return;
        }

        let finalName = name;

        if (hasOwn(params["rule-providers"], name)) {
            let suffix = 1;
            finalName = "sub-" + name;

            while (
                hasOwn(params["rule-providers"], finalName) ||
                hasOwn(carriedRuleProviders, finalName)
            ) {
                suffix++;
                finalName = "sub-" + name + "-" + suffix;
            }

            renamedRS[name] = finalName;
        }

        // path 可能与自建 provider 缓存文件冲突；basename 换成 sub-<原名>，保留原扩展名
        const finalProvider = Object.assign({}, provider);

        // 清洗搬运 provider 的悬空 proxy 字段（同步改名表，无效出站删除以回退默认直连）
        Object.keys(finalProvider).forEach(key => {
            if (key.toLowerCase() !== "proxy") return;
            const raw = finalProvider[key];
            if (typeof raw !== "string" || raw.trim() === "") {
                delete finalProvider[key];
                return;
            }
            const trimmed = raw.trim();
            const resolved = proxyRenames.get(trimmed) || trimmed;
            const validOutbound =
                OWN_GROUPS.indexOf(resolved) !== -1 ||
                REGION_NAMES.has(resolved) ||
                PROXY_NAMES.has(resolved) ||
                isOutboundBuiltin(resolved) ||
                (tailscaleEnabled && resolved === "TAILSCALE");
            if (validOutbound) finalProvider[key] = resolved;
            else delete finalProvider[key];
        });

        if (
            typeof finalProvider.path === "string" &&
            finalProvider.path.length > 0
        ) {
            const segs = finalProvider.path.split(/[\\/]/);
            const base = segs[segs.length - 1];
            const dot = base.lastIndexOf(".");
            const ext = dot > 0 ? base.slice(dot) : "";
            const filePrefix = finalName.startsWith("sub-")
                ? finalName
                : "sub-" + finalName;

            segs[segs.length - 1] = filePrefix + ext;
            finalProvider.path = segs.join("/");
        }

        params["rule-providers"][finalName] = finalProvider;
    });

    if (
        (Object.keys(renamedRS).length > 0 ||
            droppedCarriedRS.size > 0) &&
        params.dns["proxy-server-nameserver-policy"]
    ) {
        const oldPolicy =
            params.dns["proxy-server-nameserver-policy"];
        const newPolicy = {};

        Object.keys(oldPolicy).forEach(key => {
            const names = ruleSetNames(key);

            if (names.length === 0) {
                mergePolicyEntry(newPolicy, key, oldPolicy[key]);
                return;
            }

            // 被丢弃的 file 类型引用从键里剔除，整条作废
            const keptNames = names.filter(
                name => !droppedCarriedRS.has(name)
            );

            if (keptNames.length === 0) return;

            const rewrittenNames = keptNames.map(
                name => renamedRS[name] || name
            );

            mergePolicyEntry(
                newPolicy,
                "rule-set:" + rewrittenNames.join(","),
                oldPolicy[key]
            );
        });

        if (Object.keys(newPolicy).length > 0) {
            params.dns["proxy-server-nameserver-policy"] = newPolicy;
        } else {
            delete params.dns["proxy-server-nameserver-policy"];
        }
    }

    // 默认指纹补全：vless/vmess/trojan/anytls TLS 节点、ss（shadow-tls / jls，Concord 读顶层 client-fingerprint）、snell（shadow-tls / jls）与 xhttp download-settings；不覆盖已有取值
    const FP_OK = ["vless", "vmess", "trojan", "anytls"];
    const SS_TLS_PLUGINS = new Set(["shadow-tls", "jls"]);
    const hasRealityKey = opts =>
        isPlainObject(opts) &&
        typeof opts["public-key"] === "string" &&
        opts["public-key"].trim() !== "";

    params.proxies.forEach(proxy => {
        // 不覆盖订阅已有的取值；direct/reject/dns/rematch 虚拟出站无需 ip-version
        if (
            proxy.type !== "direct" &&
            proxy.type !== "reject" &&
            proxy.type !== "dns" &&
            proxy.type !== "rematch" &&
            !("ip-version" in proxy)
        ) {
            proxy["ip-version"] = DEFAULT_IP_VERSION;
        }

        if (
            FP_OK.indexOf(proxy.type) !== -1 &&
            !proxy["client-fingerprint"]
        ) {
            const usesTLS =
                proxy.type === "trojan" ||
                proxy.type === "anytls" ||
                proxy.tls === true ||
                hasRealityKey(proxy["reality-opts"]);

            if (usesTLS) {
                proxy["client-fingerprint"] = "chrome";
            }
        }

        if (
            proxy.type === "ss" &&
            SS_TLS_PLUGINS.has(String(proxy.plugin || "").toLowerCase()) &&
            !proxy["client-fingerprint"]
        ) {
            proxy["client-fingerprint"] = "chrome";
        }

        if (proxy.type === "snell" && !proxy["client-fingerprint"]) {
            const obfsMode = isPlainObject(proxy["obfs-opts"])
                ? String(proxy["obfs-opts"].mode || "").toLowerCase()
                : "";
            if (obfsMode === "shadow-tls" || obfsMode === "jls") {
                proxy["client-fingerprint"] = "chrome";
            }
        }

        if (
            (proxy.type === "vless" ||
                proxy.type === "vmess" ||
                proxy.type === "trojan") &&
            isPlainObject(proxy["xhttp-opts"]) &&
            isPlainObject(proxy["xhttp-opts"]["download-settings"])
        ) {
            const ds = proxy["xhttp-opts"]["download-settings"];
            if (!ds["client-fingerprint"] && !proxy["client-fingerprint"]) {
                const dsUsesTLS =
                    ds.tls === true || hasRealityKey(ds["reality-opts"]);
                if (dsUsesTLS) {
                    ds["client-fingerprint"] = "chrome";
                }
            }
        }
    });

    const highRateNames = usableNames.filter(n =>
        /(倍率|高倍|\d+(\.\d+)?\s*[xX倍]|\b[xX]\d)/.test(n)
    );
    const homeBroadbandNames = usableNames.filter(n =>
        /(家宽|住宅|residential|\bISP\b|家庭宽带)/i.test(n)
    );
    const highRateGroup = highRateNames.length > 0 ? "高倍率节点" : "高倍率节点（无）";
    const homeBroadbandGroup = homeBroadbandNames.length > 0 ? "家宽节点" : "家宽节点（无）";

    const groups = [];

    // 主代理必须 select：smart 会按延迟/权重自动选地区，覆盖用户手动选的地区，出口不跟随。
    // 地区组内部仍 smart 自动选最快节点；手动选地区后新连接立即走该地区。
    groups.push({
        name: "主代理",
        type: "select",
        icon: GROUP_ICONS.proxy,
        proxies: hasActiveRegions
            ? [
                  ...activeRegionNames,
                  ...(hasOtherRegion ? [OTHER_REGION_GROUP] : []),
                  highRateGroup,
                  homeBroadbandGroup,
                  "静态"
              ]
            : [highRateGroup, homeBroadbandGroup, "静态"]
    });

    // 静态：收全部节点（排除 direct / reject 与信息类节点），无可用节点时填充 REJECT 占位避免空组报错
    groups.push({
        name: "静态",
        type: "select",
        icon: GROUP_ICONS.static,
        proxies: usableNames.length > 0 ? usableNames : ["REJECT"],
        "empty-fallback": "REJECT"
    });

    // 高倍率/家宽：按节点名关键词筛，smart 自动选延迟最好的；无匹配时回退静态避免空组
    [
        [highRateGroup, highRateNames],
        [homeBroadbandGroup, homeBroadbandNames]
    ].forEach(([name, members]) => {
        groups.push({
            name,
            type: "smart",
            url: TEST_URL_PROXY,
            interval: 600,
            tolerance: 50,
            lazy: true,
            timeout: 5000,
            "max-failed-times": 3,
            "expected-status": 204,
            icon: GROUP_ICONS.proxy,
            hidden: true,
            proxies: members.length > 0 ? members : ["REJECT"],
            "empty-fallback": "REJECT"
        });
    });


    const appProxiesList = [
        "主代理",
        ...activeRegionNames,
        ...(hasOtherRegion ? [OTHER_REGION_GROUP] : [])
    ];

    // App 策略组：proxies 前列为切换目标，后列订阅节点本身，两者缺一不可
    apps.forEach(app => {
        // 应用组 select 且默认跟随主代理：否则 smart 独立自动选地区，
        // 用户在主代理换地区对 AI/流媒体等流量不生效。需要时可在应用组内手动改地区覆盖。
        groups.push({
            name: app.name,
            type: "select",
            url: app.test,
            icon: app.icon,
            proxies: appProxiesList
        });
    });

    // 地区组默认使用 Concord 原生 GROUP_T0 smart 组（支持失败重拨、1h 域名粘性与 tolerance/max-failed-times）
    const regionGroupType =
        REGION_GROUP_TYPE === "url-test" ? "url-test" : "smart";
    const smartPriority =
        regionGroupType === "smart" &&
        typeof SMART_POLICY_PRIORITY === "string" &&
        SMART_POLICY_PRIORITY.trim() !== ""
            ? { "policy-priority": SMART_POLICY_PRIORITY.trim() }
            : {};

    activeRegions.forEach(region => {
        groups.push({
            name: region.name,
            type: regionGroupType,
            hidden: true,
            icon: region.icon,
            proxies: regionNodeNames.get(region.name),
            "empty-fallback": "REJECT",
            url: TEST_URL_PROXY,
            interval: 600,
            tolerance: 50,
            lazy: true,
            timeout: 5000,
            "max-failed-times": 3,
            "expected-status": 204,
            ...smartPriority
        });
    });

    if (hasOtherRegion) {
        groups.push({
            name: OTHER_REGION_GROUP,
            type: regionGroupType,
            hidden: true,
            icon: qureIcon("Global.png"),
            proxies: otherRegionNames,
            "empty-fallback": "REJECT",
            url: TEST_URL_PROXY,
            interval: 600,
            tolerance: 50,
            lazy: true,
            timeout: 5000,
            "max-failed-times": 3,
            "expected-status": 204,
            ...smartPriority
        });
    }

    // 兜底必须保持为最后一个策略组，默认出口为主代理
    groups.push({
        name: "兜底",
        type: "select",
        icon: GROUP_ICONS.final,
        proxies: appProxiesList
    });

    // 全部节点被 excludeFilter 过滤时「静态」已填充 REJECT 占位，转换期留一条告警便于排查
    if (usableNames.length === 0) {
        warnLog(
            "[Concord_rule.js] 订阅节点全部被 excludeFilter 过滤，「静态」组已填充 REJECT 占位，需代理的流量将被拒绝，直连规则不受影响；请检查 excludeFilter 或节点命名。"
        );
    }

    params["proxy-groups"] = groups;

    // 规则先命中先决定，顺序：私网/广告 → NAS 厂商服务 → 传输层兜底（NTP、QUIC，须先于应用分流）→ 应用分流 → 国内直连 → MATCH
    // cn-domain 排在 Google / Apple / Microsoft 之后，避免其国内 CDN 域名被直连截胡
    params.rules = [
        // 防止代理回环
        "IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
        "IP-CIDR,0.0.0.0/32,REJECT,no-resolve",
        "IP-CIDR6,::1/128,REJECT,no-resolve",
        "IP-CIDR6,::/128,REJECT,no-resolve",
        "AND,((IN-TYPE,TUN),(DST-PORT,853)),REJECT",

        "RULE-SET,private-domain,DIRECT",
        "DOMAIN-SUFFIX,home,DIRECT",
        "RULE-SET,private-ip,DIRECT,no-resolve",
        "RULE-SET,ads-domain,REJECT",
        // 群晖官方服务及其 DDNS 直连；须早于 geolocation-!cn 和 MATCH
        "RULE-SET,synology-domain,DIRECT",
        // 系统对时优先于业务分流：很多节点丢弃/限制 UDP 123，时间偏差会连带导致全局 TLS 证书校验失败
        "AND,((DST-PORT,123),(NETWORK,udp)),DIRECT",
        ...(BLOCK_QUIC
            ? [
                  "AND,((DST-PORT,443),(NETWORK,udp),(NOT,((RULE-SET,cn-domain)))),REJECT-DROP"
              ]
            : []),

        "RULE-SET,youtube-domain,流媒体",
        "RULE-SET,twitter-domain,社交",
        "RULE-SET,tiktok-domain,流媒体",
        "RULE-SET,telegram-domain,社交",
        // Telegram IP 段规则加 no-resolve 避免域名流量中途触发同步 DNS 解析；客户端仍会对真实 IP 匹配兜底
        "RULE-SET,telegram-ip,社交,no-resolve",
        "RULE-SET,spotify-domain,流媒体",
        "RULE-SET,ai-domain,AI",
        "RULE-SET,github-domain,开发",
        "RULE-SET,steam-domain,游戏",
        "RULE-SET,paypal-domain,主代理",

        "RULE-SET,netflix-domain,流媒体",
        "RULE-SET,disney-domain,流媒体",
        "RULE-SET,primevideo-domain,流媒体",
        "RULE-SET,appletv-domain,流媒体",
        "RULE-SET,hbo-domain,流媒体",

        // 图标九宫格里展示的软件，规则同步补齐，避免图标有、分组实际没包含
        // AI（category-ai-!cn 之外显式补 Muse / Grok / DeepSeek 等）
        "DOMAIN-SUFFIX,chatgpt.com,AI",
        "DOMAIN-SUFFIX,openai.com,AI",
        "DOMAIN-SUFFIX,claude.ai,AI",
        "DOMAIN-SUFFIX,anthropic.com,AI",
        "DOMAIN,gemini.google.com,AI",
        "DOMAIN-SUFFIX,muse.ai,AI",
        "DOMAIN-SUFFIX,grok.com,AI",
        "DOMAIN-SUFFIX,x.ai,AI",
        "DOMAIN,copilot.microsoft.com,AI",
        "DOMAIN-SUFFIX,deepseek.com,AI",
        "DOMAIN-SUFFIX,perplexity.ai,AI",
        "DOMAIN-SUFFIX,meta.ai,AI",
        "DOMAIN-SUFFIX,oaistatic.com,AI",
        "DOMAIN-SUFFIX,oaiusercontent.com,AI",
        "DOMAIN-SUFFIX,huggingface.co,AI",
        "DOMAIN-SUFFIX,poe.com,AI",
        "DOMAIN-SUFFIX,character.ai,AI",
        "DOMAIN-SUFFIX,midjourney.com,AI",
        "DOMAIN-SUFFIX,runwayml.com,AI",
        "DOMAIN-SUFFIX,elevenlabs.io,AI",
        "DOMAIN-SUFFIX,cursor.com,AI",
        "DOMAIN-SUFFIX,cursor.sh,AI",
        "DOMAIN-SUFFIX,kimi.com,AI",
        "DOMAIN-SUFFIX,moonshot.cn,AI",
        // 流媒体补 Twitch
        "DOMAIN-SUFFIX,twitch.tv,流媒体",
        "DOMAIN-SUFFIX,twitchcdn.net,流媒体",
        "DOMAIN-SUFFIX,ttvnw.net,流媒体",
        "DOMAIN-SUFFIX,googlevideo.com,流媒体",
        "DOMAIN-SUFFIX,hulu.com,流媒体",
        "DOMAIN-SUFFIX,max.com,流媒体",
        "DOMAIN-SUFFIX,paramountplus.com,流媒体",
        "DOMAIN-SUFFIX,peacocktv.com,流媒体",
        "DOMAIN-SUFFIX,crunchyroll.com,流媒体",
        "DOMAIN-SUFFIX,soundcloud.com,流媒体",
        "DOMAIN-SUFFIX,vimeo.com,流媒体",
        // 游戏补 Epic / Xbox / PlayStation / Nintendo / EA / Ubisoft / Battle.net / GOG
        "DOMAIN-SUFFIX,epicgames.com,游戏",
        "DOMAIN-SUFFIX,xbox.com,游戏",
        "DOMAIN-SUFFIX,playstation.com,游戏",
        "DOMAIN-SUFFIX,nintendo.com,游戏",
        "DOMAIN-SUFFIX,ea.com,游戏",
        "DOMAIN-SUFFIX,ubisoft.com,游戏",
        "DOMAIN-SUFFIX,battle.net,游戏",
        "DOMAIN-SUFFIX,gog.com,游戏",
        "DOMAIN-SUFFIX,riotgames.com,游戏",
        "DOMAIN-SUFFIX,leagueoflegends.com,游戏",
        "DOMAIN-SUFFIX,roblox.com,游戏",
        "DOMAIN-SUFFIX,minecraft.net,游戏",
        "DOMAIN-SUFFIX,mojang.com,游戏",
        "DOMAIN-SUFFIX,rockstargames.com,游戏",
        "DOMAIN-SUFFIX,hoyoverse.com,游戏",
        // 社交补 Discord / Instagram / Facebook / WhatsApp / Reddit / Snapchat / Pinterest
        "DOMAIN-SUFFIX,discord.com,社交",
        "DOMAIN-SUFFIX,discord.gg,社交",
        "DOMAIN-SUFFIX,discordapp.com,社交",
        "DOMAIN-SUFFIX,instagram.com,社交",
        "DOMAIN-SUFFIX,facebook.com,社交",
        "DOMAIN-SUFFIX,fbcdn.net,社交",
        "DOMAIN-SUFFIX,whatsapp.com,社交",
        "DOMAIN-SUFFIX,whatsapp.net,社交",
        "DOMAIN-SUFFIX,reddit.com,社交",
        "DOMAIN-SUFFIX,redd.it,社交",
        "DOMAIN-SUFFIX,snapchat.com,社交",
        "DOMAIN-SUFFIX,pinterest.com,社交",
        "DOMAIN-SUFFIX,discord.media,社交",
        "DOMAIN-SUFFIX,threads.net,社交",
        "DOMAIN-SUFFIX,linkedin.com,社交",
        "DOMAIN-SUFFIX,signal.org,社交",
        "DOMAIN-SUFFIX,line.me,社交",
        "DOMAIN-SUFFIX,medium.com,社交",
        "DOMAIN-SUFFIX,quora.com,社交",
        // 开发补 GitLab / Docker / VSCode / npm / Python / Linux / Cloudflare
        "DOMAIN-SUFFIX,gitlab.com,开发",
        "DOMAIN-SUFFIX,docker.com,开发",
        "DOMAIN-SUFFIX,docker.io,开发",
        "DOMAIN-SUFFIX,visualstudio.com,开发",
        "DOMAIN-SUFFIX,vscode.dev,开发",
        "DOMAIN-SUFFIX,npmjs.com,开发",
        "DOMAIN-SUFFIX,npmjs.org,开发",
        "DOMAIN-SUFFIX,python.org,开发",
        "DOMAIN-SUFFIX,pypi.org,开发",
        "DOMAIN-SUFFIX,linux.org,开发",
        "DOMAIN-SUFFIX,kernel.org,开发",
        "DOMAIN-SUFFIX,cloudflare.com,开发",
        "DOMAIN-SUFFIX,stackoverflow.com,开发",
        "DOMAIN-SUFFIX,jetbrains.com,开发",
        "DOMAIN-SUFFIX,golang.org,开发",
        "DOMAIN-SUFFIX,go.dev,开发",
        "DOMAIN-SUFFIX,rust-lang.org,开发",
        "DOMAIN-SUFFIX,apache.org,开发",
        "DOMAIN-SUFFIX,maven.org,开发",
        "DOMAIN-SUFFIX,gradle.org,开发",
        "DOMAIN-SUFFIX,vercel.com,开发",
        "DOMAIN-SUFFIX,netlify.com,开发",

        "RULE-SET,google-domain,开发",
        "RULE-SET,apple-domain,主代理",
        "RULE-SET,microsoft-domain,主代理",

        "RULE-SET,proxy-domain,主代理",

        "RULE-SET,cn-domain,DIRECT",
        
        "RULE-SET,cn-ip,DIRECT,no-resolve",

        "MATCH,兜底"
    ];

    // ── 字段净化：订阅透传内容 ──

    // 1) 顶层功能键黑名单；客户端自管设置原样透传
    CONCORD_TOP_DROP.forEach(key => {
        delete params[key];
    });

    // 订阅 sub-rules 引用原组/规则集，重建后必然悬空；脚本不生成 SUB-RULE 规则，整段丢弃
    delete params["sub-rules"];

    // 2) 客户端设置段落中的死键：只删 Concord 不应用的键，生效设置与 INERT 静默键不动；
    //    tun.congestion-controller: bbr3 回退 cubic，tun.gso: false 删除以消除 offload 告警
    if (isPlainObject(params.tun)) {
        CONCORD_TUN_DROP.forEach(key => {
            delete params.tun[key];
        });
        if (
            typeof params.tun["congestion-controller"] === "string" &&
            params.tun["congestion-controller"].trim().toLowerCase() === "bbr3"
        ) {
            params.tun["congestion-controller"] = "cubic";
        }
        if (params.tun.gso === false) {
            delete params.tun.gso;
        }
    }
    if (isPlainObject(params.tls)) {
        CONCORD_TLS_DROP.forEach(key => {
            delete params.tls[key];
        });
    }

    // 3) rule-providers：删无效非对象条目与 path-in-bundle（override-expr 仅属 proxy-providers）
    const droppedProviders = new Set();
    Object.keys(params["rule-providers"]).forEach(name => {
        const provider = params["rule-providers"][name];
        if (!isPlainObject(provider)) {
            delete params["rule-providers"][name];
            droppedProviders.add(name);
            return;
        }
        delete provider["path-in-bundle"];
    });

    // 4) DNS 上游：剔除不支持的协议，dhcp:// 规范化为 system://；
    // 清理后为空的列表回退脚本默认值
    const cleanDnsList = list => [
        ...new Set(
            stringList(list)
                .filter(
                    entry =>
                        !CONCORD_DNS_SCHEME_DROP.test(
                            entry.split("#")[0].trim()
                        )
                )
                .map(entry =>
                    entry.replace(/^dhcp:\/\/[^#]*/i, "system://")
                )
        )
    ];

    const cleanDnsPolicy = policy => {
        const out = {};
        Object.keys(policy).forEach(key => {
            const cleaned = cleanDnsList(policy[key]);
            // 清空的 policy 键整条删除，避免 Concord 对空列表回 REFUSED
            if (cleaned.length > 0) out[key] = cleaned;
        });
        return out;
    };

    params.dns.nameserver = cleanDnsList(params.dns.nameserver);
    if (params.dns.nameserver.length === 0) {
        params.dns.nameserver = [
            "https://1.1.1.1/dns-query#主代理",
            "https://8.8.8.8/dns-query#主代理"
        ];
    }
    params.dns["default-nameserver"] = cleanDnsList(
        params.dns["default-nameserver"]
    );
    if (params.dns["default-nameserver"].length === 0) {
        params.dns["default-nameserver"] = [...CN_DNS_PLAIN];
    }
    params.dns["direct-nameserver"] = cleanDnsList(
        params.dns["direct-nameserver"]
    );
    if (params.dns["direct-nameserver"].length === 0) {
        params.dns["direct-nameserver"] = [...CN_DNS_PLAIN];
    }
    params.dns["proxy-server-nameserver"] = cleanDnsList(
        params.dns["proxy-server-nameserver"]
    );
    if (params.dns["proxy-server-nameserver"].length === 0) {
        // Concord 禁止 policy 存在时 proxy-server-nameserver 为空（硬报错），兜底国内 DoH
        params.dns["proxy-server-nameserver"] = [...CN_DNS_DOH];
    }
    params.dns["nameserver-policy"] = cleanDnsPolicy(
        params.dns["nameserver-policy"]
    );
    if (params.dns["proxy-server-nameserver-policy"]) {
        params.dns["proxy-server-nameserver-policy"] = cleanDnsPolicy(
            params.dns["proxy-server-nameserver-policy"]
        );
    }

    // 5) 被丢弃 provider 的引用清理：DNS policy 的 rule-set 键与 fake-ip-filter 条目
    if (droppedProviders.size > 0) {
        [
            "nameserver-policy",
            "proxy-server-nameserver-policy"
        ].forEach(field => {
            const policy = params.dns[field];
            if (!isPlainObject(policy)) return;
            const next = {};
            Object.keys(policy).forEach(key => {
                const names = ruleSetNames(key);
                if (names.length === 0) {
                    next[key] = policy[key];
                    return;
                }
                const kept = names.filter(
                    name => !droppedProviders.has(name)
                );
                if (kept.length === 0) return;
                next["rule-set:" + kept.join(",")] = policy[key];
            });
            params.dns[field] = next;
        });
        params.dns["fake-ip-filter"] = params.dns[
            "fake-ip-filter"
        ].filter(item => {
            const text = String(item);
            const legacy = /^rule-set:(.+)$/i.exec(text);
            if (legacy) return !droppedProviders.has(legacy[1].trim());
            const rule = /^RULE-SET,([^,]+),/i.exec(text);
            if (rule) return !droppedProviders.has(rule[1].trim());
            return true;
        });
    }
    if (
        params.dns["proxy-server-nameserver-policy"] &&
        Object.keys(params.dns["proxy-server-nameserver-policy"])
            .length === 0
    ) {
        delete params.dns["proxy-server-nameserver-policy"];
    }

    // 6) hosts：删除非法条目、自映射与别名环
    if (isPlainObject(params.hosts)) {
        concordCleanHosts(params.hosts);
    }

    // 7) dialer-proxy 引用校验：同步改名映射，校验 ntp / mesh.tailscale 拨号代理，再清除悬空引用与环（避免整份拒载）
    concordFixDialers(
        params,
        params["proxy-groups"],
        proxyRenames,
        tailscaleEnabled
    );

    // 8) listeners / tunnels 引用校验：同步改名映射，清除悬空 proxy（含 GLOBAL）与已删 sub-rules 的 rule 引用（避免整份拒载）
    concordFixInbounds(params, proxyRenames, tailscaleEnabled);

    return params;
}

if (typeof module !== "undefined") {
    module.exports = main;
    module.exports.main = main;
}
