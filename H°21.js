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
    // 组大图标（每组一个大图案，渐变高级款，无框透明底占满图标区，深浅都清晰，内嵌 data URI）
    const GROUP_ICONS = {
        ai: "data:image/webp;base64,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",
        streaming: "data:image/webp;base64,UklGRqg8AABXRUJQVlA4WAoAAAAQAAAAfwEAfwEAQUxQSAEYAAAB8If/n+o57f89nvOcsxuSDbLB0sJ7cajiQWpp3pC+697i1oQGqztOvYVKoIJDUrTuhDZJDUmD1JU2QYJudGnYPTPzfPyRYnvmzHl9tBExAfiP///j///7qog4/2/1SXvvvYpIj0rE6YaC8agbOpGekVNfVXhcHZwy8MKTZs2efdL1P1u46Iku/Plpx7191pw3bb3ZlAqP6/sq1R6POK8eG04a3Pagl37w0gu+vXbl8CifzrXDa2776sXnv2zGcwY3x4ZevZOejIg6xYab7vPfH/7ET279K59gfBqNj7/m1tvmnn3YPrtgQ6eq0lNx2ucAQHc5/PTFvx9+lBuGGEOIZsan1cxSCCEGbmiP3L34qye+aCMB4Hyl0htxXgFg6n7vvHzJGP9tXYcQOc5TjPVY4oZjK+Z94n92mAjAedfrEFUBsMX09131O26YYkxmbKxZijFyw/tu+MQbdgEAp65nIb4CIDsf85W/riWZYkjGPFoIkWS876fveqEH4L3rRYgKMGWvWd8aJWl1iMa8prpOJMMd50wfAuBdj8GpAP5lp/86kUwxGbNsKUaS/Ovlh20NwDnpFYj3gGx/1tL1ZAqRmU8xkLzrmwd4AJXrBYh3wG6zvrWetBCNbZjqSNZ3fGzvPsC7jicqgLzy88MkUzS2pqVIMv3gXVMAqHQ38QA2e/8dY2SIbN0UEvnnr+xbAd51NHWYsMdFD5NWJ7ayhUCGm187CHjXvZwCOPyGR8mUjO2dIsklZw8BotKpXAX0v+Um0qKx7VMgl5+9PaC+O4kHhs74BxmDsQRjTY5edyDgXTcSBwyduYy0aCzFFEm7agYgrvtI5TD1nOVkSCzLmDjy7f2BynUc5zBw6v1knVicVpPhuu0A32XUQQ5bSMbEIrVILj9zCKLSUVwFTPsFGYzlGsjl7/VQ7SQKPPei9QyBRZtq8ubXAl46h3PY5AOryGgs3ZTIK/YFfLeQCnj5L8nIIo6Rwx8ZgGqHcIJtr04MiaVck3+YCWhXEMXk4+6iRRa0BfJLu0FdJ3AOu99ERhZ2ilw+u4LvAB6TTn2QIbG4rSa/MYRKCk8EOy4gI4s8JS4/EtCiU+CQexiMpR44+uVN4KXcHAavJAMLPpF/fAG8KzRR7LmETCx6q7lmDqBFpg7vfJCBxZ+MV22JPikvj8ELEwM7YAq8cz84KS2PF/+cIbEbRq46BdCich6vWc3AzhiN53lUBeWAz5CBHTLVvPWZ0GKqMDSfTOyWiX94ObyUUYX/uoPB2DUjR4+ASAkp9ruDY+yggemkfnHFIx5HrGdkJ03G+X3OF44IjhhNkR3Vas4TaNE46T8pMbG71rx2G2jBqOubT0vssoF37QFfLA5yJWtjtw1csReqQnHaP581O2/g3XvAF4lq33wG6z6suWx3+AJxkCsZ2IkjV+yFqjic9s9nzY4cePce8IWh2jefwboSay7bHb4oHORKBnboyBV7wReEk/75rNmpA+/eA64YxE+cz2DdijWXPRe+FPowh2Ps3DUXKVwZKI6qIzt44Px+50rA44ixZF2MkfMne2m/CnuPpsRuPsZPoGo9h2fczsiuHsaOhLac6g53MrKzpzh2CHyrSYV5HGOHD3x4B2ibeXyWY+z0ibdt6Vx7VZjJxI4feIV4aSvFi1fFzsfaPoaqpZxu9nMGdv5kj82EtpPHJRxjDzDxwa3g2sjjlBDYE4xc0C+ufRR7PmSpN8Cap2rVOk4n/pY1e4QW7CD4tvG4kpE9Q7Plu8K1i+IQRvYQA7/uvbSJk50eSD0FhnQSfIuIDixgZE/R4sje0PZQfIA1e4yJS/vbw2GvVcmyZinGGJNZSTHwbFQt4XTjxYzMdwqRjxtDKqgUR18s2g4VZrNmti2QHP7nokWLbvzTapLRiok1f6i+FVS2viumXFkkH/n6yftuAwBbveCIqx8kk5WSxXgctBVwDSMznRLXfHoXAaCqHgB2Om0FYywkmt3/LOfy53EQIzOdjFduB2ilDgCcegWmfowMVkYMnAefPdEtf82UqciVJwHqBE9QnAJHLSGDFZGFkVfC567CexiY58SV/w3v8KSdYnDOKjJYATHwlwNO8qbynIdTylOKqw/GBMFTWQFD548wpgJizQ9AM4eLGZjnyOPQh6dYFJj+PTKk8jF7aAuRnDlMeyxZniLneo+nXipUM39EhlQ6jPw0fM60fwkjsxztnmfAPQ2AF7j3/4UMpWNpZDp8viocMhaZ58Cz0IenV1Qw+MURpmhFw5rX9Gm2xA0sZshTsmXbiD5NADywx0VjDLFoGEenQXPl8AEG5jnyWniMQ6fAG28mg5VM4pIJkinBlg/RMpXCm0THA6AOcujvyWTlwshZ0Dx5fIyJeTaOTIGMD0Adtj59BVNt5WK/m+xcjlS2uddylfjnARk3kAqYOv9RxlQqFjgLVY4qnMWamQ68AIpx7BSYcRWZrEwYePsmzuXHYZt7LObrwvEFiAcO/w1ZpyJh5NHQDLnTGJmvi8cb4D0mHr+MjEWS+IeNkeGJK2gZmzv+ICrY7dw1TNHKg4lvgubG482WmO3EBf0y7gAo8MIfJqZYHpHfhJfMaP8tjPkyjkyBNADq4V5+AxmsNMzWTYfPS4XDxyJzNrxZMwAnwIl/JKOVBWteM0GzIm7iDayztnKwKYA6TD17jAxlYXF0T9GcKJ63OlmhQCpgj0tHGVJJMPDDcDlxejEjSwUQB7x8IRlTQRgf2gaSD8HgWlrBAM5j4HV3ktGKgYknwufD4/2WWDSAF2x1znKmUAzRfjHBSS7EuVsZSweiwHZfJFO0MjB7bDp8LjxevT5a8QBSAQd8g4ypCBj4FTjJhV7AMRYQ4Dyq2XeSoQii/fOZyITDTg+kVEaAKgaOu4uM1n6MnAPNg8qxDCwlQIFtP72WFgrAFnvJg3Pft1hQcBXw3AVjTNZ2xsd2gsuBYOoIc58ZwHngVd83Rms3Rnsfqhx4fMxSYQGi6DtyOVlbqyXetqlI88T138FYXBAv2Pgjw2RsM0vrXw7fPI+DHjUrL0A8sO/F65hie7HmeTmocA5rlhggHjjwFrJOrRV52xRI00Sm3MxYaIB6+Lf8mgxtZYkzoE1T7DOarNgAFUw8cxktWisx8OPwjZNjWLPgAA8MnRsYYytFLlRpmsP3LZYdpAL2/w4ZUgsZH9sRrlmC7R9lC2YOcA44egkZrHUY+SH4Znk52lL5AaoYPPZ3ZG3tc2PTFBcydgGgAja/4H7G1DKJf90arklOtvo7UzeAKPDs75IhtQpjfTSqJimmr6F1BEA8qpk/IkNqk5qfkUZVeJ/V7AyAAu79fyFji0QungxpkPZfxdAlICoY/MAqMlpbJHvgWXDNEUz9HWOnAOCB5160niG0BCNfBW2OYr+YrGvAVcC0X5DB2iHYuc16FwM7B6AOcthCMlkbRN60kZPmyEXdBHAOA6fez1Rb/owjm6Axgr6lTN0EUjlM/egIU8oe7bGXwjVnh1FaRwHEATOuIlPMXeSp4pvicUxM7CyAeODw35B1yt0N0OacwdhlAO+x0ezfkzFzt0120piFXQeiwGafHqZFy5fxkb2gzXAy5TdMHQeAArtcnZhivtLYG+Gb4bHvSlr3gfPAKxaQtWWKYzwbfc1QzBixLgSoACf+kYyWp5qfgZdGVDiTNTsRoA5TT36EjFkKvGVTNOUs60yQCnjeZSsZY5aWbt4MkUkLGToTIB6Y9iMypuxYWv8CaCMwuISxQwGuwqTX3UnWlhkGvqQp2/7JuhWggq3OWU6GzER7SzMUMxnZsSAKDJ35L1rMSuDlTXmBdS9APLDvtcYYs3J+Uz7I0MEAV0Fe/XsyWDYSb5+IZlzR0QDnMDBrCRksE8ZHN4c04oudDXDA4MfW0oJl4uGBRjj/LcbOBqmAoXljjDELNrIr3PgTDK6jdTdAFHjV90hLzWPkifBNmLKy2wHiUM38YWKdg+ObMXG46wFeoC+/nSEDRzVB8cLHjF0PooqhrzFZ4+Y2weNkxu4HQIHPMTbuJmgTZvUIoIrzYt20hc2Y3SuAU7mRsWGLejtwMvRHS81a2IzjewfwOIqxWYukAYpv9xBEN7mdoUHG+54NbcAvegjwmGXRmrT6wEb8tJegssN9TE16ZN9GLOolQPENxiYNT+v5eDmpx6d4bUg9PcHGK2m9vcGe3+aren2Thnt7Dns/yub2hDxmM/b4zu3tiWz6R6bWWdhLqPCykWSt84teglZfY80mrd6/AR6n9RAU+41GNjhyySQnDTimh+D9N9iwn0DRgON7BxXOYmSzFksj3tYrkH4cPJZSw36KRpzYIxCPGSstsWG/aILikJh6AOKB1w4zsWnfboJgcBWt60kFVOfVlti44+GbsOkjnc8Bg8feyZTYvLc1Y8qjHc85DMxaQpoxA6c0AZh0O1OHcxXk1b8nQ2IGbfRguAYo5jJ0NvHAvtcaY2QOjcMDkEZc0tlEgaEz/0WLzKNxzZSGnN/VVLDVOcvJwFwaH9q0ITMZu5irMOl1d5K1MZuBl0DRiIMYupc4YNqPyJiY0cDLmuGwx7CljiUVsMelKxkjsxr4oWYINvkVQ7dSh6lnj5GBmY32gqZsfjtjl1IBTvwjGY3Z4cHNgNcvMHQn9cArFpDBmN1of/4vSCMqnMOxzqTALlcnpsgMRy7drCEeh69P1olEBbudO0yLxhwHfm2Ca4Zi75XsRN5j4vHLyMhM1zwDfWiG7LasC4kHDv8NWSfmOtSnwDcDil8ydh2nwIyryGTMtnH1fo3xcnHXkQqY+tERpsSMJ/51CNoUHN9xnMPWp61gqo05j/w5PBrq8KJR6zDqIIf+nkzGvEde0BzBxBW0ruIqYNovyGDMfUyHNAfq5jN0FA8896L1DJHZN45MhTQHn+4mooLBD6wio7EN/jkZzVUc3EkUcO//CxnZisEuF22Owy73MXUN8ahm/ogMiS3BWWiQyIQfM3YLUeDZ3yVDYktaWr93k1DhExzrFBUwdMH9jImtGXnHlpAGebw5JOsOqhics4qsje1Z22XQJil2vpedwTng6CVkMLZp4LvQhyar/pixG7gK2P87ZDC2qvHhfaCN8niXdQMPDJ0bGCNbNvImOGmU4gXROoACQ2cto0Vj+3wVHg33v2UqPfXwb11GBrawpenQhqmcbqHsxAMH3kLWiS2c+KeNRJqG6YwlJx7Y9+J1TImtHPhVKBrusN1dFotNPLDxR4bJyJYOPKJ5oriEdamJYuDkZWRtbOnE+7aHaxoqHD4Wy8x54FWLyWhs7ZpfqxSNd3jmXUwF5irguQvGWBvb2yKPQ9U8eFzPWF4KbPvptbTANjfet4NoBhwOSFZaqhg47i4yGls98stQZLH6DVNROY9q9p1kYNtbnC55UDmDoaCkAg74BhkT2z7xbxMgecABMVkpiQO2+yKZorH1a35GFFkUnfBdhkLyDlPPWc4UWIDJ1uwNlwf04aRURs5j0hH3k9FYgoE/3shJJpzb+m9M5SMOePlCMiaWYayPhEcuPS6zWDquAva4dJTBWIiJ/5gKlw0nz69ZOApMPXuMDCzGyM/CI5/O3cJYMs5hk/f9kYzGckxxGjQjitdawaiHe8UvyWAsyMBr4ZBRwaZ3WiwVBV74w8QQWZSRB0NzAo+PMWRtuDGigt3OXcOUWJaBt2/uJCsqz7yXKWfrpjTEAxOPX0ZGFqYFzkKFvCo+mjKW+JcBaYJ49B93J1knlmbi0o2dy4zgGf9ivgMvgGLcOwVm/IhMieUZ+X5UyK2T6xkyduH4kwqYOn+EIbFALa3dAS47iv1HY8YuHnfqsPXpK5gCizTws1DkV6trWOdr7jhTBzn092QyFqmlh3eGy5DH9HXJMpW4YIKMI6fAG28mg7FQa54nHjn2+DZjpozrNoaMF/HAHheNMUSWqtmDzxLNkmL/kHJl/9pH3PgQBQa/OMIUjcUaeD488uxwPWOeGHku/Ljwgo0/8BcysGDNRrYTlyvZ6R6Lubq9X+Xpkwp9M/9AhsSSjTwRilxXOJN1nhgfOwTV0yUKTP8+GRKLNvD2ySrZUtn2Pkt5Clw8UeVpkQoYOn+E0Vi4NWehQr4V72SmGPkW+KdDgcE5q8hgLNzERZOdyxgcbmHMk6WH94B/ypzD5FlLyGAs3hSmQZFzlddxLE+M/OUg/FPjKmD/m8hgLN/I66HIuqjMY8gTa964MfSpUGC7awNDZAFHu2cn5/IGjz1XR8sTA3++K1TliYk6DJ25nIws4pqnokLuFR9izBQj73mNQCv3eM4rsN8/yMAyjlw6uZLsiWzyd6ZMMdCuPRCAV++9VwWw+4WPsU4spfB6KPKvOLiOlikm0q46Zmc87laHXrmOTCzlwIugaMPKzWWdKzImcvniC2e//e3HzL3pryQjiznaX7YR1woqu95rKVu0EPgEYzCWc51OQYV29JjNmC+SKT5uMhZ05I2VSktA/dcZclbmltbtDIe2dNjpIcYeQ+AcKNpTcci/gvUUAq+Z6KVF4PEVhl5C4t+3hKJNRQf+ztRDCOEN8GhXxf4rY+oZBJ4Jj7ZVnMxgPYLIBf3OtQ4qXMfQG0h2726iaF9xW97B2Bvgy+HRxooXrIypB1Dzs1C0cz9O5lj3C1wwUaWlRP3nGbte4O93Eoe2FtEljN3OLEyHR3s7N/QXhi5ndTwaFdq8wszRZB2u5gVQtLvDUXXsboHzJ6m0HCrM4VhXq7lI4dD24ifOZ+hmgcueC4/2d9I/n6GLRd69JxxK0MFdx9C9Unpob3iUocdWy1h3rRR5NCqUosOedzN0qxT5XlehHBV7rWDsUhbt3fAoSY/dl7HuTinxXVApCnjscTdDV0qR70WfoDAr7LWCsRtZtHejEhSnx+7LWHehlPguqKBAPfa4m6H7pMj3ok9QpBX2WsHQdVKwd6MSFKrH7stYd5tIvhsqKFaPPW9g3WUCVx6JSlCwCjePtXWWwBX7wKNsveubz5Q6Ss1lu6NC6Trp/wQZu4iN8YY94VG+IjhilLF7WOA8B0UJS4UjljN0jWCc2ycehazYfilD6hSB8W0Qh2KuMDiPKXWImne8DF5Q0B741DrGrpDIG4dQoaydx8EPMFgnCORnJ0FR2uKx1QKG1AEC73kNnEOBKyZ/gAyllyIX7QoVFLkTHLycwYouMJ49AEWpO8Vz59NiuVnN5W8EFAXvgXesZ7RCC+S8IThB0TvFfkvIUGIxcvUJ/fAofanQd8Y6RiuuSC54NuDQARWY/j1jsKKKkX8+EfCCbuhRHTlMC+WUao5dOAR16Ize4XmXjrK2Qgrk0jcAlaBDigdevpBMVkCRXH7mRDiHjuk8Bk69n6m2womB4drtAI8O6h2mfnSEKZWMBfKm/YFK0EnFATOuMqZohWKBXDJrMpxDZxUPvGgJGWOJpJpcNWcQUHRa77HR7DvJkErDAnn/BUNAJei4osDArCVkilYOFiM5fO6zARV0YQUGj73TyNoKIUZyzWd2AbygI0sFTH799Y8yBSuAGMilp+4MeEWHFgUw42ojU7Q2sxRILpk1GXAOHVvUA/udsYK0OraVhUiG66YPAl7Qxb0C28z+xXoyRGshC0b+/bwDAVSCji6qQDXzS38jGaO1SookH73hsK0AUUGXFy/ANicvXkeyjtYSKQQy/e3j+2wEeIfOL94DbuePLF1PxhAteykEkvee/5LJALxDb9ApgEkvm3srScYYLVsWI0k+cNXRuwBQFfQQxQswOPPjPx0hGcdiyo/FOpBMf77o0B0BeBX0GsV7AG6nU398F0mGkCwflkIwko/cfMFLBgBopehNinoA2Prwzyx6mBuGGM0aZinGRJLhjnknTwMAVSfoZTqvACbv9qpzbxqJJGl1HaM1IsZ6LJCkrfvb5XP23AKAqgp6oM5XAmDClJd+5PtLVwaStBBDSGY2LswshBgDNxz+xy/PP/QZGwGAViromYpTxYb9015/+hd/dUfg48bHT/Zk4+Pz8f/y66vOOHnattjQqYqg5yrqvQDAplvs++K3XvrVpWsfGeE4TKtWP3DZxR986UHbTBEAUO8FPVxRX3n8+2rK5F1POP6Yub/66aJFv1ixcviJr1r6k0ULf3b9SbPnHLTZ4Cb4966vUodesIhuiCe+2377Tnui+x7QhyfsVFWdCHrNIs5771VVHZ60eFX13nsVEfTARZ+04D/+/4///89NAFZQOCCAJAAAsJUAnQEqgAGAAT4pFIhDIaEhEqkciBgChLG3finJzcDbgAPLFlVyDDBfJJebIE2L/hfyP79MS3Xfxp/t//Z/2HoO70O0fcb9xP7jmi3if5N/gP6f+3n+I////y+6P+q/zvsm/TP+u9wD+F/w/+4f1f/Kf6j+5f///2fUZ+s3u6/p/+79QP8b/oX+p/u/72/Kz/aP2Z9yP7TfjB8gH8p/q3+z9m//F///3CP6n/mf/T7gX8j/rn+99kL/Mf8P/Dfv19CX7A/9v/Nf73/9/QF/Iv6N/uvz5/3f0AegB+9/uRfwD6//kH8H/9n8l/B39QPNL+7/j5+6X9K+jeuJ7fftF2VeoPP76mY3eUfAL9Xecd7d22+n+YF6xfUf+f4fWp37T/g/YA/jn9a9De8w+pf4z/p+4F/GP5n/yP8v7pP8//7v85+XftB/PP81/2/cB/kP9F/4f999of18ftz7Cn6s/feO8pph7oaJ/4xB4EaYe6GiSddja726saPeHtTXP52931Vdz1Nhy9TIheoyWlE/8Yg8CJrmgctvubE5w6iyj6v9BLN5kFVhXpTIAWl35Yvlp29Ldy9JdsrQc/x8FCZ7D9r4cuN+s8rvNXaylL+XKQxpl2yzPJpdWcVMmz+b3/7/C9Gctufkv8oVPfq5wFPpB9fMKvIa1m/GIOKW1jw2nrWOs4knVdcDH3/lv//aor6yEP9v8vovUf6STIvUf4hVfXSqYpCxO+0nOGq7Xwb5/61bP///9F4ytXLEH8MEKDMORY/zG6I7/jf6gLl/m5GI0YMTg8G+cCgd7DFnAHSWTr4WLNs4T//////8dqVIoCB8wRmp9BNvpi1Gwb8T5nqcyjAWdnsvS3k9q8c1XUwYyMEFT9hL/T/+5kQTXDmw28mN5h8gsmMuLN/+udfehFA4wxU1/hVLHu39l5bfgT3tW8bwaweSeFFMi/nU84Abby//9FR1WgrVunkGX8G8qK5FEL1l7sNTEBcbQxT24F9erfWDT/iwErjRq+zO8vy7XTEaRhM4/r1CESWroaJRNblUVz1f4J69C09+b25CE6pxnI5ISbVkje8qzpCUJlyOa3MUsqMjC5olH+koIZNTuW2ZKS6wVI3BXPUuheDz0UDjEHJijEsGsjda0Lljxc+buGh4G4oQlnujjJ3s9dVAepI26GBR/leR+kaTO4WZVSZ54JAyLzhVkhOHrvXbpCoH8Lt/AffhtoHopnuj4JbhidT6IaWlE98XSP8dMZe8GakC5mekSRUUDTGwuJ14UIKDccSOgzVFDNJgZFJJCn/AEb90WSHd+bEoh6knhPm0H7wBCfpskhpgGB93NCD7Eny8TAGOQTBuN0FCQ1fBkYJ55mQzyik2lsQ2fzG2ZCCVt3By/RHHOaCXMLKOdA4uNf4tIOtoXFsXwDMgFC4N/7puXQL1VsFKlC7nymy9JcwoIJblym01N1eGve+5BfAbCbi3TdtjRWno3uhon+s74KAeRhHOs86IkR3YS3v6ffyzjK7DiXCE/lfZWVRlMIiZJxiDwI0tbAxtwMzWvzHSOiuv3xtyjL57Fsnf0hi1N/9QqjYt9qj2xlGk9hlNMPdDRP/GGI5iHgRph7bAAP79JAAAAAAAABm/vdsn9uCkwe8QZ4yiYQm55FSJSuDsXC0gc3QgKmSpH/D0ZWQEM4a+0y8GZ9/XEyTKh70hk06soqEeWkvzwsK7pozZt0+znd8q6x7FDsUPI4YFHaCFEwu0GIzwo4sTjqH4uLGWSsvwgrzPudbqUcsr8qCgugwz6kcvOLjbk7M2grdTDsijIbXu4DFcxMn7vtxxqQm5LczFGgUmXLgBvfWCn1BLzTXagOEQE1mzOmuZWeTS6cnVlY60JfQT/8WPAbrJ2Xt+MyWj0t8Ws2HSy3vT+5k5A03jnIt8YvweMWqXfFQbbIHSm49vUfFio/OF3odEwOCvS2uOpopb459aDW8vCw0Q6ln1fWzkaVgLQpv3QvOtFR35++LqLZKwHHKqdeTnT+tOxOa/DTNEUSVW+pRmPrzcYA7gEzsPJf3bCFcqgwsoLxMa860WIgiOzE9xklwm50KrKOFYolQAWJ1HYjU+/fO6X2nzvBnp3SltWsXouE/3RWLdA9blJCA634iWRX5pGnFwNEAAA6fzT6oljF15dwGl2aKwe/x0IJ5CImuccwnIBmhW3JydrJ1290n/JRzTJInjgL4jjyrM2dUKvIAo1dp0cXjaGlsOAuJXxnSE9+LRGuU2ZqKjEUkEcO2GKiAhhiqsJwt4QFZZMVbc8Cw/xdzGlvdUc31t/40p0qsMmk/tHWqB28+eHiIgautbvSc5Z9XIJ80u+S9PZvJg/wQT+Ti5/wUs0OZto+JbPCVI1ZvMUSP6gds3V/h7QCNeZ05dfEwGnOloVrAAJDy7OWG//hdh7/rCCy1eG840tWUuTAA+9vzg+c24Bj36yhIirh9mkAtNB1lIQN9tGfMkynDH3FS4JENcM7CBQPBXBkIIJ8h/7YQUDRt7OnNpA3gG0qxxLt95vlD/oL/e/5Eb/D8fjOpCAK9VMdlPlqUTbAnYWkkFpWDeca6GradGMKpN8OsP8b4Avexgs7QFSD+m78ULeRC7v0l4E/CwyT8Pky745Erb2HBFVObVyuj8KqS7xRPJNeptZ7QlsXLOEu9q4FtD//dAJ0gcrJNhDzf5bLaqa/RXzgV3tkgveCHFBCvoNOFgYwz/SlHcBBxoPP5jlycj8nyoADZ/EAv/+8z//0za//+PZx8++xLjt6BMt3+05Dsv3uXGtP+3p49Lygd1moWIP2SI/2ZDCoGocgF/vX4P/8DiAr4pP1wKK0AZ1dlDc0jIO4cKkbb+o97mXhWzZsxlxhd9m2gm6oCjglFumYwtGHfsElsnKjxdO6nMCVFC2Ea5/aNdXzWW4N6S9t0JE4APUS4eQRr7D+5Dqp2qGynGMVzH6tK++TMmird/ksHV9hkv5aqdoaH3kSe8Izf3xLBx3qbRlSQwsusB+6K2Lpxfaap6L33v7RWHe0QiKmEIkvnw7vZHiVg7re3C6HDU/8XNJHFWzC6XDjIIRV15wS6EhpC1uXrdFQ2gFkG8hGCcyUiHldVhi4KQ5Ec7+WaA/Qytn5akrA5K/j6ck+LaVa0K3yas9yMbhEXqWUQUf/NHNYyRqJx/v8yuVc5nidbHvFn0dckKRuD/tmsUkAE9/ISYQn0b6RMFm5x/iKyVLaXzwa+YZAq7vgaLf/HI4sAqjfbWqz6Mwyw32eYnyS8tT3IRZmo1PXBlZVEpbfhruySrFKzBidFp31m0an4rDTBUdRAUQtpwVB2pSvYw6i6m+KCAi67XrSj8DDd5pLtacPSBhTN7+INXa5ZHfpZ3gB/TvCIAFuDRCxnrt9wHVaC6uXv5jsvFHGDWu+GM0eKcceejgJtVtAXXqUZa5lynMIKivONcCdXJdNlUrAXmUOBO4OsJz6PS/HQkgaPfQr68ZWE1YLw0z0OnQU72AMFMsfAEu1Q71h1/SVbzZHDUvSKvxV4IDV2zU+nJWK/OoBqMujuBCZnJ5AOAP+NpBMyLPJowKSPRzhyfOc5bpUoTLju8Ld6EWl/F+kan2tXMikDK9UcSfNAcu1OY9TsRn1xyPclemZf/jrLLM90mfNyg0nCJCZYVZsLkirTx8IvacGijpKJb7ImNoNGyJvuzI+w/TMnCCZq+6LCxh0RqkjgiW9Y8j/lqUvwkpsAKrFkkNXycD9wIIcnQBAUaUzXpDnVHm/c62CE/jb1ylq5+tfx9+EoBO3IolLb6vnICbr6jVUl6NYIna2wOgdyCJBqIlurYolZxvIVY4JtwtmeY7J3POLOCckcu6pgmy34PpNIaySS6WncWlCx9PM8jzwbwjlreGK6jQxArcSAB51HOqm1WVU2h54dqiV9WR7NOecb1NHmnjENMp5uE4ghBQbNfsTrTcBq4mWdRl82vByGAqumnJnSHtU4fm7ptJckRlUHQ4OOvFejYSycB9/mp66+/1gPPHnRdO8alL5AatVdWMWLWd4zwvUbYL8lVeIlebsFuueFUUtiBTXiS/BfYkxAxzLQ2aBWzVpd9PG6824RcpLas5UJxieuS9TS4CBwRvy0DaPkgm274hoRAK2g7XqHwuwrrUK7Sfint70kZIETcD1fKZjQZYgsqeEKGAT42IEyXAXVdMF9EwOfc5+lpuyCv7/nC8x/Dfz/ZjYWpPG6c8x0kHSBj8OMbFjPKKfapdOGR6GWO+um2scMPSBM8SenCQXlDlkqJkrbqrCnSmSqGCfAbkDLZbxgRIp4A7+ulQ7xPv3RB6xUrogTXxj7Le9cBEeqlGHe+no9H4BYb79gBzfLnXEMAzLVZWM5rAVRNnEMYd+NW4fyyhBWJ2R83NAhUwP1WMnYg38sB9JMg5kQ8BMeUHtk1mSP9mjSnvUMKge/PfNTP7seblekfeVtEbrogwI0+VPTpmMJvCJsDhi23ymifMNt/XbRVk1e3fQb/eeCHDosb92FgKN9sByk3EkkrJvjazZmikuf4x30hpS7dgUQe0NkxuJKDeShGCjOqZTLxcEuEgBgaC3XLxIOcRv4KibLcOq9+9pajF3WrxWpulJdyGZfAgDAT92hWEzzgPSqRStJ0ltJWHX291gEkeOIYP3HC8Hw/5s5GHhJyUFoEu/8miR8CF1MK2gfvbXqMbWQ/omPjspIWc0/x6To1oz8jnXk4OZ5Z0zuTRekSFtjFbUowlEGVdtu77i2ZYBTIQLKXspSWX1kArmYPPb6aoS9D19ygUxHap4Ql4KQcpnKf/xCgTThuvxV0rLVrPM42qfZzpnTSCD7QaEr1Qus/qFSgpIUMmwHqFSi0gsCL+gbBrTvDa3/5vLxJQPZPvjf6jEwmpwA4lwdU5/JfQXaNHTtFwLzpGlTyAnAdQOcNL1CjRQPTAy2t1thVkUsdDsYPnj+KtxbxNuhNf7KNXHSa7UPXBCno/Jrfci7wGJA7aairvEoD8gsu/aV3BXRN1g6OEq5FX5Un3KVc0Ggt6waQpFU4PYmpPY2oJdBnhpLFmZi55hUsEFlvuJa0bHf+ClzNVnBDJHrbbTigK8M0u+tt7pkghbd8Pml9ST39rjuFPDrOj9TYWuJLmKHroUtUbST+7TrohoC4iJODYEyBM6+AxTMPX97iS0lt3cM8tQDNEOqasq2ExOIIgOn8cTk5R9pXfgXYoQ7WgL97AAETxPqgXu47wsrdS9o0bMQutLmH/NG0eY9F/5qt9oxLrD80dwCzZVfitY6zKeUL6L5uXYwlIVAEpT/gM5ETZ6pEHABo6xiw//fLqQ7Tt8FwFKns+hCVl2RHKxNfjzGsv2Xr8jj4M3JpMOD2IGzV/YI/Jjfq58xGByM1xvOCDCDOLFuQt2CbI3CYCVMYrhh0wHHlf72s5C1MKPV3AR4fqRXsltw0rTO1hjcfr003Kl2pQnjmRRnFOu4BWAH9lWL57L6jAcYNwixIEUcivKXYJ2MGiLXyWmlyKmsSTQUx+IXp0sR9rfVkE5f/Mg8ZEgN2fBZkyrg6LO7Plpg4UsCFX+suM4mQOpAeussdeOKnVSfW27EBXoYQMwN8LF/r+gmcznEn4GY64S1Mh+OmrDVWLVqFkeIjRP38EbP42538RqNiUtXIrH7NRhy8ZOasrz132bebmSUDs2bte7BqqhHNIcprVkYw6pm2Jk2Gxg+PWnlLF5JnCaqC3s9lT4kz6oWk3rhcagpeFSXfqb5z09xqBtD1h4qzjPU58ng3Kdm3bY0CRzu/5AcZzXAJCmlUd+u/7tCXrgpyn/9RUMq68PQ8VzC0T/meY/+g7vJTgovO6iQtE9X9rFDaNaHLMtxoym2P6Zz+HLpNsijG43VB+NsoRYMRQYP73G9WGYufvsz07kvc/3dc2C9h43UrGX/VgGsnFnNj9/RfWc/AocM5+8iQAAdTJ0MPO7mW7iaWJAezU0RQBTWJMfCCjTIzyOZMPYEPoZy5+tMnJK+Fnp29fmeHP1629zTVFJGyqBvdv6s4V4s4ENrUHFMQM3FAry6rExxJdkyXvXppEMI6gtUfT9+UapD7TtSmQaR05ctZuRcgtr08iVGP2Xo3c5vlrogSkHIz1kFIRBpmrhTr8I/M1T4j7A5uLAwyHjukuo6OJIVAquM4cy16SxT+3AWMerUxUoFSbn+TZmqYCCjsMZcYrpQbhIMYWnePUUPF5ayR/z8YpyFYWat5MIdTVNdVG5tiXvk37V2cOmdmOxwKBNiIYyAC2Qm2YPiweKIiekSdalmXUygHtmPccSCJ6oSV9a+oRy8c2AsJ6/TrqwQURO0QZi+mESNVlGhls678B9pRb5FPkfUdPXq6dXz5fiRTcofKM5uTzRNjOdmnNMGhYyi0CIu/eoDc3VPnjOZARjhivoxboqoUAmjDLBpytpBCkDfIAM/QsT/wJBo59BMQOTTVAwjqCwms0PPUdzkS4BWSlo99s9o4vLVxhLXiGTyG4p01jwD4RQq6w+VdTPUCbVtyfL2kpAulRyQwiYlVOEJCy4x0rsvPkOPVQd38op9qBRIG6ZW/uk5tBt2XWZiibq06V4nXoUpySOY1d+k7SLfZvCy2cE4TPWfuQUHcBZ2eHIk0CjIcvq3IdlLPBnPjWOinXQmPLK6DZGuMBOF9eQYkGWJFW30XB2TFe/aEb1dLZuilEZk+hkEOZ/PuI4KCYAhMgV9ta56j6Xe1tSifKB0fywq9V2z5i0HHzWOu/cN71yiNmfjhYbwXr6aG0YOdfdprtmKzmYkoLWcGG+Y0ZollpM/b7lMLckmsJe9Zfy096thnKiSwBDO2hdfchuiFVpxknIfh6oJxyrAwAAN2LKLYSwqOtnRXz3PEOACR9Ysq2ekNl39aJIEIbTLHtJW0hMvWFyOBqO1Dt5+U+/a1Pirx5feYJq/S+HAV8cABtB8R2aeH5UNxQbBzyAB/CNVQhfUtPBXmf5g10pXYdK7ndORFMKn9MoeDzvsfysqY2zoa3sdkzTi/+elaZdB+vwSh0C8I0z0giNlQGakZupUyMlXwb2Og5/N0AllN4/FLvkzcABvVCOn8IDfxU9Tv94rvqCX44cpLqIbybJEvLiiLAIdSB3kw5tfPQUfB3CGEKquPsg0WXQz9wctWomIPof0yE/vTsGAA+/0cZwHWXSBkVROTv/RqT6qGB+j8HMnbNeLAFCr+cT0IrzhO7kADwra1QXzg15ynWtYno4Gc9zLSa+MXWQv2bzteMa4KrBEuWw+iM8RaWX8GfZB1RTmzb9w6L1YTtkalME0zIiCAkRQS2T04+uU1z/ZNpMQK0bmjxipco38b//59P/8DEf/8EgQgtoxecMhjmhunmUUxGK0B1wwBsp9ZC5Q8attn8ha4i4LxYdWRYhLjgyl1vlnokolsc5A93yGcwAHlKyCgQRaTCDh+VOSAYW/hfhFQsYRSyd7+eEO4L/H+eBUf05eelR+qdEgY7sDqdir1agqBMeOtxj/mIwUh+oNKakXiYb0dxKNEXmfVFAX/jBMDCrfjJ38nCnJ1BAGBwi+gE/1dMhpdehGypN7wT3dGVZG0BR6Hye5hxaMLkJmzxKJOcxtyXSloNHDBTVA9u//faea/zPB0ts5PGc12pFQjfEfll1mYu8dCgpHTpVWs3+GnUgQUtigpsqt1EkT1MA0mP4K71w9fHPC6FG27F7Qgga4gyoY3ZhSXoSfKXduwe7RJQIYv3BC7VFBSBRQQGy6NNYB+cDI7+lkkGM8PsUFAJRxt0aDPRakgSrSj6uraO7/kSCt6AQ1h1uK1n/OtqBnTxmF6Y2VUM+Atb4OKdJtm61m0iiebL86bp4i63gOOEQG/hJp+ueBV8NnsIt89aDAcAsdljJcUIwYjR88NeKLsu/OJfVofOIerZBTCtXdj/CQRJm1mBkM/SJpcxxRXGLqyvYCxvZbfjBIG77u+/O4xPSxOmUYTei9kAr9ctXJMwtka2BXozvoliOvo3NED2LpvTJaIEk2uzP8lWRHYCdQ2Nsq5GctYjBRg5tT0HbGnvc5Lj3/zkbcBn8zppZBJlLpUg9RlE/cJ067XYmBzQVOKx0gTD5ONURuLxDJJDHBWnRrdajP7zmB87PmWZLajiTBnqoe+6ruFxLV0Lo4vgxd8aoE4+dYtW9AQXz2ET0F5sD7cYByx2L7Yb7W+MOZ8cOgavlxuFoL2BDjhsdffdswkim1WKuw1N+lo3W61Ri7Veeaxk6SWkIgN8ds34IKBzMqvNRcid4LrccrfN92VoBlrD6KryQ3sIC+W8CpJdJqsBn+pAwhdkse4xd9WSgEz5tvIH3efnyqMVZsOoRnTh4FV6VGRGfD1nocrU7hSuV5S6/htZ010lPeDrpnclTHLeE+DHJsqVdwxdJd7lySU07KTnuBPFBIeoh4z+2Sh0bqLoEn+BraLFGVv+KtksCy9uRqHuuND+Rk/O8SBe1O6PGhRJ/ngottQadEtahVdFD76mRb+C2VCmz5rO/ds6q8zn/UyAJfeRoXBZytWkMcgMnDQVOVZJFP/HIP8Cnx+WfR7LmESXNfJLiL7pf8HnjECDVx3uT7PuZ+SuF+IgxvIWWo9P+ISVCligDQWdmkKLfohOrWbTTzAOmWtj60v1HiWZRD6d9/YDxZP8WvzasmI1TMOLHwdnXbEeGwFx7vKxhNdZJKf/Llyv8py3jNrzb5g7+BfHlovI2GLC/vtAgpyx6mhm19btq2vu9JGN2E+tYwRW1Lg/2I9k2hn66MOE59pGCrpVDFGxXjDkdS8Ie94TwPGevtrchObfAVMqWwYrk1I+8nQ8IchELy0366uXgbB7FND8mlEG8TgFPwzYVf51Ej8l4BzTXMAN6+K4BPtXAiWLLffYN9i3Vs0EX2NDTgnvCGPbXuLinuKN0C/SNqRWa1G+jREeQMgai/XfKA55tdZ7ph2VaD+Avdbpz/oC+ccGRPNdp/fcB2y9paGeVuNp+F49Iclvg+/P/ZTF8wAe0D0gxbY+8uw/nUkCGAaw7bDc+X7Be/jDYAWP4EQfklsNvG93ObMLq9mI6MDODuhH8dTt0ILddKYu8zjtU8ay57qQyuZhflCr7/+yKiJy3DVRoaz1ESl2ghQvmYEiJBs1J4U/YX50qUN3bK4enGIZeqwGzCGqNL5I4IxRa+8ef3Pd+q/3Lxp7KEL3u7sOsX/dwlRVF1V3ZF/TAYRnz1/SszAbPYr38bq2eFtfRpzuuJvwdFdPHEhZsH61l30p5CtfuqJVNAUkH4NfwcgNArgCVjIrM+EXMaUcGz1vtdsSKhZObzMg5lMgxgPG3eOYNHO815x0egwckreiehrRAiRJ8tgLUha1HWKQeJ8yMOFjgXJYXEGjXALU4hLIy6ZRWyvFE0hV55tMrBdGMXyJsSQuuEFXgvuDWJhY6e4lDklqKVO8ErbenQaYsRhCtccb3K2txWtOqGx/vRroI0FTM4GW20skrSFPFj4qI0F1dTHAl1aLpJMZ1gFTchCnDDc1/Wr90BCoyVVWCdXrnNgrcdcPei5XjYC1S35seDjxxm3GnL6tCom4oZnrmb9o3kZlqNqcvsNbxApgoAS7TQ68k+jy4Jr3aSaLn/bHBPqBPTMLmCbNsCeQPXFtJ1HcA4i/qGV6ewfX51PlfFo4fMsrfbVmT1iQtaEmdX8a4/RiPvjeShqvcc0lBCrTqCpwa/SU1cgifPs+Mq+v37xUIxK3+2txO1W0RTlJqQdZLPwUrxZjEE0J77VaY0tFy44ZuEyEOa21o07F+RZS+gD3MhkqAzNxuUUNq+5qyqpdwzuZmoA3YrcIFiRjW/kjLkzqXQT1h9Fc965CcZeA3QGLsLuvN4Pwzz40q+jHrTqBbpPzbK5BQk1MZ5SnCXgLfH2f8ubzXww/WgaGW3lkSl2RK+kmp3iJTe+6GlHLmnqlSuTfI4KATorLbJG/KywEjqmPVYzi8ggV3IOPrhzR4xU/y+f8yu019t7qVjGqcvJ+lUNtrY6NaE0m56ACFvuHXZw5B/IwAKPOLuommW56MdVIvQn2dNQuY/POj/JEN4v+nM7Ywc+Tppw8V6TfRQFVFtocx0cPLO2x0HcTtr2I96mL593ljzggHNbUe7rs/UFyU3K2UGbNcsWI3gNsVX8kI6QV4S4koV+rj28aim30ORgzz1AKt7+TXPujhAldUjL5lyc3Dlg5Qe6y6+qOiDHNN8YhCwshwDWUjhRw3DsWHPH/VSYCgZLf+lNHoqrWxJfxVsVZNlzVaEMJhwWR2nlYS+vwI9DH005ABUXdEKtAGsaeRdZMsbtzP69ZAY3TTwXZdMaOusJehBlxsdI+uP4cSUydgIe+Ry46c4ZkkFSfkvWlqBnT5jbnLxKrqUc3TVnrVrAb4jagC83GJw0StWy8bONi7aTSi8kNZBTJs3Kn4sQ0Rr3MlOTJOgs+sjQIVXMjprkebjQoBNxnyNvZ5Mu4VD7kpdzSWLFc3wneFrIfiC87/0VkiN6Ql+bFSRSdT/gwVtC8Rpr8JokAp38Ltyi3lxdJx8ZVhwQAA2ZfJKZEUlr+BM/yQ4UAcTLHbw9n3jCrAic9WqLlxbxwVSpy2qTUWz1a2WUxIuwnmPDUepd45JW7GPB+4eS1edQj0x9lcih5ci4WAHJsRVkteApuLIMsXZe7CXyA7Jt74UPjHSPrj+HEiZnLh7ZhyoUm/o3NHjFUMP3c0hCJUxmoHqIhmMqvud5t7cOKrcPZc0+9vy+O33/DW+Rh4Y1z5zKqOT8wPe0bT5klvysQWyF5lLlJjU1An001WZJkGl2EHRhPuIgKyZ1R8rJybQ1hX7PB/OR2EWIkXQnTa1SDhB5Xu+uq3X0lOMS0CQ00TuC3u2ZWDUAVrTRJnIvRs97co4wYBm6//ZvQAAD3gs2Eber6pwP2aWYpph7/88D61zFxWwbIHjtGn+mPqZBKgy+9zIS4sW85yfHpaU/H07dW4pY84DWCPl7go0kktLjS25y39zpqCwmyTO50lBoA6D9NNJvB2sArQwp4RnSmRNh2v0LgdR0ZRCkkcAjL7UC6pHlo7D2Id8KoSo9i9zDQPqClPYddI6ZJlM+Yg6P3YCIgV6qv5qrAyNZDCC+93NIQk/s2af2WNEL1ST9DrfZTLhSBFEzyd+jb+aJPf4oNn1/RBY/R285nE48DRlSgz6RHyuuNkyjRyQYwoiED3Jnag1gn0nNrhw5IP1xp+TMgdwMHwVUmRd/d/XZICXjOmg/pKwGg97Vy+sTq9p6J+PU04jJPPssF4LhlL8Rc9uNurnA1N6fG090491T7GpHy2osx8lvzo9BjVv/7+wK3cSef/5GcAAAATE7kXTnFXmzlfAJHDDtnDKw9VTaO4YHOGvfHo0xHTzvD0Tg7VB50ZvBDBPIeQSR+lxGRla+1zFsfGRpyiMYRrWObzMIPETwncbPL/fOlGAOxG0i148jFwL/IyRQIrdac2WjgJaP/4B0WD7Mhh/NPT6Exr5s4/cPt+9p5v3+J/MMfkR4WU4P4kOa1dvpm1hpzwLHVYnRjAT1ktOtB6dR08HW13IKjavKONfs/wIlrYru1dRp2B26HVQGCdG4mLhFCQoRGMivPY8AKWtTT+R64ynFfNj3iar4IrfvWUuDjT3uk+C+TLmX0+B/gtYJrKJM2mik2zHr1olTBYlLk1rxc4nAY+GNp2rOYegGA65CeGYJKHp41E/9IBkPIJ1Bllwhbv3P6g3Kg+gmD1XyfP8aqzMR9JJCfFL07mxCcAtmp4Evn3AhH98b4DOI6EPKEMt0Vxa/pIZqgVOgYcNt+MIDStXrm2NVj3Zxv/V3SnhwBPN4pdEx7584jotgkZl/kyaTcqWk0W7VvCrm+hzVdofwwDRmrLgqbEAAAIzY3QRhm/88z7V3HVqNVOfGahob5y0nKg2SG8RTR4SVfOC/fu2/vlljcxvclmNvZgutzRRaGP81khyfKoAzOTZWM/yxgPRYJ5IjELawyG0adfZPIaaxv4c45z+mbqxa/eRQWUU0Ur8KG+iLVGGYgFGT3K3LKhv+1+jBBTwUX7IGpqoyaoLW3z4SzqZ7C8Ix//3Ugl6tb58f9r1MWyZAp0mXJxpWw69czHFQo9WkdKNb6XeBbv1t/2qydY13k1GxBfQkcgReBH58qhmn8f5chX40NgymVuJQPm2jUPEGWoZEyDiXkLmxXjCWZHUWoGU2MO4MwaovAC3+q2xVK7O8lSzECAPPHOz5dfPQ/nQM9xgnZ+aQdhN0kf7K1q8FGzOvJR+qdvTjhpV+PwIpYPuPHrA2Tc9olFM3dwzLENBeT+Z8ZGORGsPUxGDS2TYOzMQg44sGURkhtLiQr3oPrJpDcDpvjFszLKIkI4XU5gaPYya27uisgJFxftd57xx8fzPZmI/xamSbzZ+ZVvDKxdz8qi++LqvPzL8ZGvkiAJshtLY8DfGLK2J6WCsloiT85C9yUm8OvStJ67nZvxuCCAAAAAAAAAAAAAAAAAA=",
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
