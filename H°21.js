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
    // 组大图标（每组一个大图标，半透明中性底深浅自适应，内嵌 data URI）
    const GROUP_ICONS = {
        ai: "data:image/webp;base64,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",
        streaming: "data:image/webp;base64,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",
        gaming: "data:image/webp;base64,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",
        social: "data:image/webp;base64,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",
        dev: "data:image/webp;base64,UklGRjASAABXRUJQVlA4WAoAAAAQAAAAfwEAfwEAQUxQSN8CAAABHyAQIDSZ8F9kIyKCkyMQSNrfe4aImAAaGw25te3GDcQm5UUlsDQgQAlASSwA5yDXf7NPENH/CZBc204cSJyjABSSonBoDoEFCk0haMGvHhCgOtg9d0T/J2D9iayR5SQ9yilGnPb1TJqsA9jWM27KADbVjIl38J4ZV1OAdpwJkzfIjkkDdNC6M06gkHUThmigVWcMssuqCQoDrakxzM5rOjkca8Y5FLSi0kCdV3SQGFaMkyhortJQnedOsJjMjbMoaKbSYJ1nTtCYzLTTKGbGcDvFKnmcYyd4TGLtPIoJA+6xJHKKVBAZRw6TRNqJFCFD7pFkchoVFY9OMJkEnEkDbdB9NFg0SCofFBcPgsoGx6lUTtGG3U+RXE5nqOAyPsMhk+84lx6iDbyfYdCorJVk/goqyIzfwHEylZ8Bbej9Z1iyOf3HZF+Prp/gvh5+p9vX42u21/OuZPsSrLleCleuS7Jl2ho100vjynSJtjxbpea5Ve48L5UrzyXbnsLWqVlunTvLS+d6CpdwewZbqT6DW+l+Ry+l6+fIJd3++++///7771+5l5T+FLmV7ne0leozMKX2EF5C+hBunTvL1qlZTKc9hpeMprlV7jxbpeYxlZboJaKJtkbNZBot1UtCU22FmsteAppsP69ms/tpt6az/ayqnwDyjyDN1ssfsONo8jOggsz4Dawkc3oFQ9a/abRyhONgcojgsu8UGZ9hJZfTIZqrl0Mcx5JTVFAZD5LKB4uLBkPVR41VhsehJBBMFqhkch4tKgo0Uy8RR0LkBJFJpJg4spLIKdREvcQcCLETPCaxSh7n2BqeThPtOCiTJ2hMZippnGfWOAxo6gSLSZmuZHGeW+MooAUdJIaysJLEecUaBwEt6eRwlKU1HJ3XrAkKAy06Q9GlrJ5gMNCyM44AKesnCRy04UzoGaTsnHE5gLbUjFoHl70941IAyu6eSR0HUPaPOCVYLVVylg6XH7EAVlA4ICoPAACQawCdASqAAYABPjEYi0OiIaER2oy8IAMEtLdwukcc+3LO/GCAv92/L3oD+05D3w+8a9gPr382/cL+zcAB/AP6TuAP1m/QD2cv1A9wH6cfpL/gPkA/VX0ZvY5/VX2AP4n/L/S3/cj4N/3D/bn4CP2E/82sveIf5n+LP7R/VPut+5fkX769Lz0p5EzxH19+5fqn/vvyR+Bv6B4J9wD4Avxj+E/2z8v/7V+y/GFY75gXqt9H/1/8m7yX8APcD5XfcA/k39o/0H8z9Mv5P/t/EG+Kf0f2AP4L/Of9F96H0Yfnn+T/vH7g+oX8Y/pH/E/p/7n/1H7Av4h/KP9V/WP3q/zH////HiQ/Yz2CP0v/P//ffv///xu+7mM5cT6fbuXpLtlztYbcu8i1A3mEyYQI0w9u5ekuX0qnE6ccUqIEO7ZdGSYw9u5eknunpxOkb8Yg8CNMPbuXpLs+QKZvSzCBGmHt3L0l2y6MkvZTVbTS1MH8wTiCsU4gqZw1xI4NjD27leIpTv+w+XZhAjTD2iYJNL8F53kWXRkh82JQYixh7dy9JcW8Z5U0mMPKmaGkhEjG5jipZd7Ely7tBpMYW+oE/h8oNAd/ZpM6q4c0k9G6IbdgEidjB5juUYygUgdStG0GMCMwgRQj9R7enPHtwexynlDQX+QtIZ2HUtuu/8zJe24DGaG1e16cvvhbviy6Me56CQvelKBIeNLIi7vdn+NpF7Z1dKFHoiYVKhTHhpx4H2uwSAlfmECKDzYmkitdqMyB+OMYeQSBkgKLkhl2/d0nFssD9CuVjviThtoxJAYe3cFNcMaoYPLe+9FbkRGXOtsoiKQqHEUPOrhQjLvMnKjcg8cLIjuz2DZdFmiafR2wDmgDDkY+v65Qx2TjuUoJhctwPmQaWcuVa24iejMoy4VNT0l2xz0a67TXLKDkhx7KMyzY3QAhriV+74SMSYZDskN8zKrL3L0l2y6McdxiKuFty9JcZEo0+UYfNuhSXbLoyRLUNf9ZqhAjTChS2ukswogrFOIKxTiCsU4aeSSxyHZB4EaYhruCNMPbuXpLtBTQtu6mHt3L0l2y6MkxZFdhOJXkgt3L0l2y6Mkxh7TLG45XsflDmhl6S7ZdGSYw9pqwf9dryLXi4qIrertJdsujJMYVUCrp5z29AAD+/jz3/MpQ0P35lRf//vshHcC8vmGQAdueYn1qcAAABHZ0QAS7LQibK6i67vPNPbTxYzxLbXjWYX7pz++U7iX741jdPpKUAtB9pTDA4v5KuLbuddF0bpemPHlypZSL0YcpiJeTWnebf9zEnvoVnrlI/Fv9SXk1p3m4Ar/IEEQ60U7oRCV2+Ov7Mcre/kLiVFXHScZ5N9VvgdVHqOGLMANcFHvhNIMOMvy3Yl/1MtaZ7QqrZe4wFiHUQt54qtDu4DpLdQPjl5YWHkzItzc0GtZBpkTPKBmKHCgL3kgosUmDR+gP218jtRQMA3CFd/+/b62+9/Ui0umAD1MHqQ9QYg657sER+AH2WHTS0Exw6YVfi/rnTNDWr4zplPmsfzUOCyX4CFxOGBRvpXgQs9Wwa68Fbxf02q+yuuvb/hX96sRNE90PtkGnD6gWn8DvP/nEfifN8KEa9GNtn5FsU+CnBlN7+/9kUlSfwP+CBXF6njJEdhpKOPtmEFPJqqO38+DHe/m1/5D0r6YVfi/rnTNDWr4gB2ky0mT7Q8AAmuAWv4W6mrn1unhX51qf6SwsCJHPvRjIGCIwZXI77VfCkQSkUnNaQB0jX8NAgfLX48QKYQWjHMIsp0AiWoaPt+CFP+KPl2JE8VWbbpjzeS1/XBohOWnQY60T1LboF/xj4sL1f2ec614a1SMhkyCBFkzJphKmR64U3akYwgS/cby50Zd/I6Kbw540p1qgaP3/6Gkd8kVAian2YOvuocel4Z5jzM8MIhPwip/PBe2TdOxCapHVXrok7hAQjgbBzHinZ8eGVWt97F/iQtKXt6eqPquUEnKIsKz5+pygmcqUgP1SWK7YxX5j54mhPcM6bU9VKudRmo6Q+MT4k7Gt2uLNz91A7hq0qmtU2sf0CBdaei9KL//uZzQ09uoF1P1GdBaQJCXq3pfRTiP16N3BmpBDfPCU0SEk2TujClRlf8NADKtN/cu2vu748NSVTO720/Vqdvm5dPZ0mZIPBMJ7u6ooLJ7Sfu3TkWeQK5BK8MconUJactk2eEkqV+dZtdRCDkJKDCSb1nMJvkAOj0rLOvXImKNZONoEYktV4lUMTpCcD4hT3Qu8eutfMdOwMO4LrCZRPWjj01EcvKg7KJV+wHmc5sywHhAzMT6TEya9T3rx2OM880chkU3iGKyhLVW5P8zsQ0H74VyO3pwIGFWqJFDAOdn7DiGipptS1LDZPxihFdu6eMdWp5qOVTRgJkADN/GAbiaOmgduMLsUbDdjq3vkdStrxzUTchFgUGcw2MfICTBNjTFEkwbmLpd1CRd61sHrfHfpvsbZNEvNb5ZgIRwNnq8aEjp7plxSoP8B4FSffmV5mHpgYrrJ3RTyc+rQ9AztrDreqK9hCHqWhQcE79DtOQNVGmceXrLP99AangAkx+PCdyiKH7+hdANn8SSanEcIV6JQ0c+qcUZPu3+5TreGaCKw19YrykONtqXiQnQV72NdYU3/4K8MAZg1TGoZWVpZTkrWajkO2oVZPF1z3xgpNSuQAYWQMt9ouQMni0tW4wL5lmJDRQgD57/cHiwjKFo9PgrdY9MIdgv31KUxSIJSMWIx++GANPallUB7MPFsodWIa9GlS4+Z7XQEBq59+FL3hvxTtp44js4pomJlDvnj/1s5XS2hR+Glfxu6KbYV2c3I+i9vNwRHFgpM57j8wnXogj/3lU09tdE5dua441EPJBuHqvrt6YyIaKmI5ilsAiYYHwk7g4wY+VHJKykBSaXK5Ur7CPdeUBOQByOEAki1J3a2NP/I0j1xEeibIxZGVhcbaH0efHA1txctyCDtEDzxsYBD9Pt1DD0pGaVQLBZEiZ5xYQILrxQ9fZxdrLCekMMoo+OvWUH2kutDdUG/jPeSQGJpRPfzPZIIlnCeUvb57MEs9+kAie/u7aE1PPp7KK3OvHAl+ZwuZKi0mrfXJxA6R4c5EXqYfAC/Ht/Q8vV0TtAgsRhik8sIXhDlfBMKTVS6A0QnVb7x9L8tQfRI8ufSPCGBM5eyuv2SFAw+LWrYdVjafvs9Qk99UOyM+fO5iFjnDErou2Wsj7LXsVeKkGCl+KAVTWoU8ZCUyrRbcZc+e+R/x41UfRkYLqC6VBmS2RGrWjo4Mejp8YsbKp9u8hlLg0QnA0E7T/g/U3pAYCtP+KjjHFivvzJVLc93p3L/7io3x7W48J8fMx5ZRR0eOf9zsiTr0ODTmjhkU20RUd3z5LrEzEfQ3G6p/n55gODLv6VACfZ+b3MxHN/Kx6BZ+JWyeCscQE8WrAuiGRcysI+ICPyecFywUqWU29m4OLyf4wZ5JBbxZOgJePzCVYHN7dp9Ju8RQkezWf4EueH1/V94qHKJvzTuaxWUiKgxsH8yvuyTOh1oOeymc/88cNiOWRZgIrDC9OYRF5aSRaGoaNU+yctC6Q70u0bOLinBT7Ia6K86rb0TSM3ItgWD1xtj+2CzsxIdbKQM3kHwyUo8XC6vevkM8twVEhqsAPpq1BUvZHKsCUVU+Itpe0USWfncKPnwEwpSlVGfWpmAJirBFpgxL4y487BoNAdlLs6ZILcqCy1I422B7OA1VCBfLujACoRFVY06k2QTNJGfHgrEDvoYifFkGIYbCf7PiY0aOUTxiyni70JFdSxAPlsVBzgDzyNgp77c76OW8SsfYDi2qoNR9q1olsMLjpTqV6tjLvIzjakDbi5w+ZlGHOl2jj2RIy8Y++Ngn8jnyyG7hKAZ1zlIEpF3MYpf92vDZfkOblcA7HDOhnrA0i9qNzR7OBGPlPVFzIuhrXozqbuOvTvO6/QDSaktvYbxOIaXX4Z5vTVuERo23IKQzZSXcP9PEEW7EtLVlleIfjzgrs2pQ0OdntSwvTFiMMUBBW4l8bwjHvoyjYfTgDt/hetC+SVSTrEW4BmzYpq1JNtfcrVgOsZ2yGgHn6EacDKpAVsdNVr2lKRSGZGAiMxI/xduXp6QYL6kuZxTc7rIsAswnzNMlIhLR6oWpyVS/ubBGhS5DViCGWmqCtKsDdTUFyQx0iubBenKIaqUO4LrCZRPWjn/oxfsXXv3FbI5DcXsd8FpKD7kxmVhiBf8OjkAW+LguQlMS/dJxfdpg5ohYVTIxzeAKO/O+nmSEovz4ubMxWNWBlnxr8N73m2BiuZjfWlHEynX7ZwGo4D4BDzMUmavK/8x9zplo4Yr9f7VjDpT2ihtxc4csO0FRerq0Iha+SAgch2PwaTxY/7pIWkaQnuacJ28WL5T+CldgGenEgdG4Xm4oIcD7UHnK8AJWz8jx0fiV1qme9DVTeWtYsHv955wb89HqbNQO6T3YO3kSMqDXOrOjG8FyGbS3luYXzXK3fBpX7sNg3Y6Fu+sHx6KXLZNWpJtr7lasB1jj8o0SPzx2Q0jwY6OT08GToAgPaTnsuRajGZiA6iIeiYbgYhn0x2Z4obj6IrN/rv0EH+b51uyKm7lYbfj0POICJHEhBfCssfLD+NhlyH4n+8ENgr10AXUvod8FSerMaWGN3uHKrBWQS/PmrgCBtzqY2dPjrd5V30sL9uJ3WECuU07dxRPRI/rYBn0ElZ+i8LOsK1pDasBphJpg//y6/TflHfgf7kzhS+VytVTVZGuu6ZmIqPLBQZWFOz6JLxb3qRd5ia6C13UtV29VrsQzTPJRI1EmtiHPeYjJOJt+asXgdKi0Mi6sVJiZ93RgmfmtZrAXkm4YDPZLGFIzoha8FHkNuyOn5g/AA/WCIIxHRfBJTD1gCzZjzlIehB4WW7WF7mpV/QAz7PRXVUM8i9rFXqEYjTG81E8ZzlnMzpbPtHDMNktRwiu6UED4/spl6iRmQzLkT6x+8uZmawXCPsHLMa+PKTB71UwUqT2wDTfxSIg1Bt8XqCAXpN6ZGnRnyLDM1DxOJGcRrQQguNjFMhtx6NmodBUQkAwXQ/ThgUmgUjcHoZNBrwZF48vB2ZaVG0HwIVN8vPHxzEPfcW27JI12kivEAALHnsACA6WgANTZwACu3x93TAAFvup90tAAAA=",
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
