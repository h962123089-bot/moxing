// H°21（基于 kanwox/Proxy-Rule 原脚本改造的通用版：手动 select 跟随主代理、地区 smart、五大应用组、九宫格图标）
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
    // 组组合图标（软件图标拼贴，内嵌 data URI，客户端直接解码，无需外链托管）
    const GROUP_ICONS = {
        ai: "data:image/webp;base64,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",
        streaming: "data:image/webp;base64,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",
        gaming: "data:image/webp;base64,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",
        social: "data:image/webp;base64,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",
        dev: "data:image/webp;base64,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",
        proxy: "data:image/webp;base64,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",
        static: "data:image/webp;base64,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",
        final: "data:image/webp;base64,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",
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
