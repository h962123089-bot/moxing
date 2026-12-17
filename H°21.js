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
        static: "data:image/webp;base64,UklGRqA9AABXRUJQVlA4WAoAAAAQAAAAfwEAfwEAQUxQSDEFAAABoCRt/9o4+v3BFHR5nWGm8DDz3IGZVlly4mMM89wi3BBm2KZyAKea4rak////VbVlVk9/QUUEJEaSHEVZmKV3hWe028CZrn5JNqTsgowsoTJ2QUr+D6RN10d72+4lU9u6PgOMXswUiiJiKssrz44dHBubxBKqybGxg2PPVpZXjIgUC4uU1ED3+OsvH2/ONR3aiqMlUzHacs255vGXX388NQwuvuEudU676lNIy7WFpVB93c1T9V3pEVAvHlRRRFbvTQ10SRKwpCskSWoY3LtaRIpqkSxhRZ555af51EAXQIBCahic/+mVZ0Sszn5Ei0it3gDgnQMNcs4DaNRrqUcm0xRFyt+OnQcSDzrkE+D82LdlkWKGowWpvX0NQBRAiUIE4NrbNSlkNKhFZMcxAM6DFnkH4NgOEdGZXNcqfzMBJKBHCTDxTTmT62Drp4DIgSC5CJhan7WoTq1reQeS5HxqHUxnJ1hQUj0DunSmKqqQlSSvyM9NRIErQoTmzyImI5vZH/8NeNAlD/z9sVidheg3gANlcsA3ow8aeeI7JDFIU5zguydGvCvKc1PwIE4eU8+NMg+iyrKpEWJQpzg0NklZjW5i3fX0NHeT19eN7DxS23oO9MmhUa+N5Cy0LDsLGnV2megR7GsnMR84JMzjZG3oO6OqxxCBRkU4VlXDnlk51/08GDyLc5Uhf4zx/hOIQaVinLjfqiFGpY4myFQTdRlesCCbrySBTUJyZbMUhnbua5ugVM21QzpzK89NBccoLkw9J3YY08WHGsGDUvnQeKioh7HQD93Pnc0z/2EIyxj5Ag60yuELMYNO6w/RCrwSWvhQDzaprPznUzFaQ/4/sWqgmPktHWM29JsZLLQSHuTKY+Vg6abjEb9Ex+/vP1SSOlqgVy3UpdT3Ft+zfaabCE1APdv/1t8MSNZM3+m+r53jGOe+lr6OiqXLYBlcLhX7+ojdlqgFktWKtkjvnTZrDgXHMi4cWmN6hoz9AAloVoIP+vkpQQ0HouUavU+rb31gmuC/VT1OFuQcuD7AOSn0yjid8p5pvD91v1UDZZzYzj5pvbFnxoni7NNG3WW2kbWIQbZirJUuZ6z0j8GzjQ8/6m4zqqBc1W6ftNsXO75x8T6xnYyDcTDeBTvBORM2TVHt9hEIV+R3q2J6o28rWozTwlYppVJ+a6+6wDjBXV2rtIiRt5GAciV4W0ybZwLrhGfaqNJxBM4JOF5SIrIMxGuZLLB8jnfmlktb13nnuogoebYVWCe0nhVle7/jzPa7z9bKQeY52GaMecbaHGaewwvYCeaZsFa2+wi0K/LbRfaAebBHZDf37M79J/ef3H9y/8n9J/ef3H9y/8n9J/ef3H9y/8n9J/ef3H9y/8n9J/ef3H9y/8n95w5lbgDqXst/3Xfpr3sw/XU/5r/uzTcCdZ/mv+7Z/Nf9m/26l98A1H2d/7rH81/3e/7r3s+/7wP8+55Av+8P/Ptewb7vGzcAvofw7/sJ/b638O/7DP++5/Dv+w/9vhfx7/sS/b5H8e/7Ff2+d/Hv+xj/vqfR7/sb/b7X8e/7Hvu+B94A+H5Iv++N/Ps+yb7vmfz7/sm/76X0+75Kv++x9Pt+y7/vvfT7Pky/78n0+/5Mv+/V/Pu+Tb7v4TcAvp/T73s7/b7P0+97Pve+/98I9L0A+31fQH/fI9Df9wv0970D+30fQX/fU9Df9xfU973GjUDfd7Df9yDs9/0I+31vQn/fp5Df9yzs9/0L+30vw33f15Df9zg3dn2/Q3/f+wgAVlA4IEg4AAAQ3QCdASqAAYABPmEqkUYkIqIhKhHMKIAMCWJu5Kq7bpcy/iwKJgGSS5+Kwv6rudY39F/dfyQ/vv7a/OFZX6l+A/7p+0vRmWx9M3wa+Sfsf+s/wP+D/Zv50f7f/G/1/3d/qP/h+4P+nn+s/tX+i/ZLuieYT+lf3j/yf479//l+/1v/e/rXut/vn+x/ZL+5fIB/Qf8d/1+wy/yn/q9gT+cf3///+up+4HwjfuJ+3P/h+SD9m//f7AH/f9QD/wdVf2D/yf9y7wP879t3kZ+4/y35bc5Pr/xZffj95+avtV/vPC3gC/k38u/1m937//wvQI9nvtn/X/xnj3amXjT2AfzU9cv+R4O34T/rewJ/Rf8B/z/Zf/wP/f/tPPR+g/6z/6e4V/NP7b/2vXP///t+/db//+51+3aHIMYxWccIG69tMan/VYLL8zQ9gWxE+056pAFREsBPJMTM/tJeV7X7CGIB73qJKtGRmEexHL+iaSxjGMYxjGMYxjGLPQ7IEqXLgS2vsT94U3X7SKnrIkSJUJ5USBEjft44Ot3wTrSxCRp53j2E+ljYomoJQ++WYv4InQR+RH+KBSVTx2l/jIyZP91A3hF/mj0BZ0qdeiz+dhl7iKn7JnwBi1caCtIbbw9+ho/9fLHEiBvjklurtntkqh17/aGKcXpSifWCEIvcTiCMMsi83pmFjxw2HglLbVEAzbh4aYtJZSo5wOCnolst+E3sy7YJfEQuKybzBovzOufN6HBcyMJWNe+OORtT9oRWIozKk9+bFbxuMGXNXdv9MHEMvfpfB2taK+AombO6/2fndBj1eXxZLJ3qBLg0NKkzZycYq4OjF5LDhzgJLA/U64hpKZ/+OJbfqSEW1XhB3SUfoJ6t6xFv/nRmrK3VrHGzXfgTO9kWU73TVuPlLhyw9Svpp0RxfCiTFfcYVSBtxZvokviUkmaq3yYDH/gIqoUaCI2Fpwxig5mm4LDVdLMhBV//OOAMF0xS15m7ZyPOwfPUsVOM9z6F5kqqBZhw9wJ5vbj+kfZ6pz87ucFwSRYZtWVww80/Vxq+sHwGqAHkEqnfCdO1oabhNUkvp94AsGtk3sYaPF52e7xk4w02/U07e/IrRn9WrXwGgWrSjNUeY202wfkxHDRP6EjrBcjOs75MJR9UjWMJJLotCLd30etqq5fDdNPUNFHh78/qpY5hiOPxq/vZ+r42C0Bhockh2NkkLlLCJbLuCeyBXE4eykM8DDPK/tGIE7rK1KeB3FqrSuceCn6zsCs+PiZ7awIn6sQD5SUs2kFGNnnhWWu2cQE8MDfdjjOL12kI6bCfBvTBNiPTK354XKubFUkykJ3YlGbKlfqN0FSfcp+xYPsRkOrr724qXD6iflUzhc4O1msNuereKy0DhVokBRCi5HVCnoGc9AXI1LfG04YcTXxAltwPxCziO8jc8EpDhzX2uWcVPbj06Fjnie8XknG+fDR63Nn3QpEcBE/Wr6kAe+VrF2XPyN3nmoOT72qq8qE5nSGVdk+adr3rn/WnMYpiQQMjvf9UYb+hrgj77EcZBSfUb+77gDuQZBgfy8lFJ7YTulStTCkngM2hfJchbLx+fgPqHUikTvzJhBlmJnOA/AiJ47HCRBAZwlUbTb4oJSfBYPOgXqRp+iaPn+8ci3jXWek3JPZywD+deD7VJTmaiyaKDrwyR82/KdIkREw6KgGVPx+eCBGuoQiLGYxcfsM/qQuGmu1xlrrAs469vd3b2p+wMwFb/L/sPqegv2b65S/t7O+WeHpe+ltP0Qebi9ex0EYfgGL2Jn+jG21onhihr5dBXjJ5B+qhQFuMttvbJ7C0ObXyjtrePN3vtfGxACrE9qFBdkuyVUe+ssQjMdEiqRUNSJ9ru1GU8XqekuCGXLT5O7JB+tTlTc1P5+ysL6yWM5eRTGO6EwRC3+A+q74bwG1vrxGE3ZzUzhl9f3uwxlGluSwv8nLNgbW5+8na3vWj1mkSzE6LF14z1sb0Jg5Iih7k5Pt5BhoNnJj9J79BEtedbfGV+hH9D50P2V7Y5KggRqfuh02G1lCydv461SKNmJFQipcICUskzg4S/fSk4yjEAphrp6JEir+oR1cVbuzEoENy0I0hI4zdYhwdK5yra3KGVpOcUS7V+EHCSyVKELPKCCnEsHNilcRiUDxzvut4MVTz0JbCr2qWZ6SQ4IJigMEP6nhkDskGlrf/sqMoxGja2r0qjq/yvRkWwfRcospFQQ5/46OvwO2qiP7gxHeZTfUFEvkp7TqdnaVlXGBRCtr4zyZXtxwE1UZZw2jdVVRqyJ0lVh0nmGJFjXlCN3eH7HRrUb95K5XO6XYu5WIn2nPVIAqIlgJ9pzD+L2nl+a+AmkBcqWF78SMgAP7tDOj5k0zPm2Ur5sF/w7xrZr5+U7kHoHzfMvszRiApGNNYIADH/RJDo/c5fUMLmcxwkWlEEiuYY7M3ReEHHwY0jI5EbCkEjrnm4koJy7dD5RDbKXbaZgrKvCk39KQhsKOiNVP1OKl7jQz5qxRjc7CcRoBCZh2U6xWiJ80peFy+ZGJw8AKuCFoOREcc74YG5ulk/ZzR5QRLYfRNfuLzdMYnhwY8veYUPsReUxgvBXea4H913lVjRwkx3AmG7vWS2+VyMm7OkVBE7aYjtFwXmKki9VH0oMeypNOqYAo34DRDsNpFpD7x9pDwbTJ5ILI12dZmsDzjlHTAQ85smVJPPMbkUNyf4PD4Bn1lmCXFlZlbxlL/JXq/zKEbex1MD+nHk9KKVqh3KvZPF8YSV4zuSmsr+v/OOFeYUs7zDjX1j5lIxOEw2uh6Pm+Ujr1z7/6WcePl4DrHxO1doCLYh4mv/4UGVM2EhCYZ8luvtZOleBUt6Wv67YDDky0X/6ez1uryMRukJ3o5Y6Frsor+ddwkcbAZjC0SRTrpH0NBX3p9Q4+ZI+sH8yGmLwAAAAAEfGlImVAtJ7DDErOGlOX/4+3PwfGQyPIDFtqyWOawo1QZoAyYO+sw3OteZZmOsrUn/R1M7eWZA7V56+QSyoICTFmaViuMipax1zi0//CfUG6ZSHt5bADGU4gvw1b2nqVK05epGEqOpgne1CYTSrc87UFdWUBRXEUOFEu5COf94CKtE9h7T9x9D2G4O8/n5Zboj2ix8QDPAjShUB4N0K8Bnieyz79eH318a9UNpjj/22lGEA1oUpM3ZhjVQ+34Ar8LG0N7u/9Fad8pvWt9/HFuKO/QfSrlfBxQq4XFyv/iHlG4iU136K/EQtHnDNe3QlCW9b/Qy1IwXk2oAUI9Qw4u1VYgoQD0djTOf+ckAi7tWQfMAZoKtPDokZBDWQc8A5LAUDEw+9y/azyy43Vr1pmx0fVOzXBVYrbCT1GNqmlpO9zdkkvCVDAZKtOFCZW0arbnfsx9pw1hvvzSLrqkpPK+hoiH0QEsEVXvZV4dlmafvmnDZBlTDcYVwsm6Hn84T/ReI7pMClAPr7jLREw0obayNn4vOm8g2zD6+9REqtrDp/OWbpDbU0wx9lqI+D7UgfeEJ4V2SK5/+3sQRfw45RfPHO07//xO+P+t86O9qZ1XDWtb2vd6dN+6xVy8B14DA7JGwEf8OL7lCFr7f0FSkoFtBmOB+jWNIwrTyLtOvAxYPWnV0al7kHlv4Yl0tr+nbPFya4kEiWOv+D6qY6dhaBxMDxeSycKPbLKMaqgdMqxARJOHyug+AyZ7v/Id2v06uESVi+Hn/KT9vLsxEyLFrszfJZoUf8hCXEqMkm2gNY3rqGLWq2VfkSYXyMR+jfd7PtGfssdU4r2TJiWOkkg6PTSEy50bWRQKOfrkViIJ3owGYd+nNNOhZu9jp1GygNa6IuPAf9vRXjNmFnYHo4+gGqPR0novrwC+nLA61VFq4OAULsiEhE8yRgSny8g2WYGe99gEbRt5maySyNI0ofZh8l0As+rZw4eqL2a8uEN0tsYh+yHQLtjV5Hf+bP/b01M09vcmRHI+hkvF9UNktfdpHwAwZnDDPZ4N3pAnzMlD2gmBPkUn3r84dHRBPj4LvFBwxb7ffe86i78Q+KagnTHmDNRxeN2YxbCZwLhpprr4pompsM+ZRxqqBGEXKAXu+ljUHN85eWyC2hjca9t3AbJnmsKfrOIni8WGjM31M1oXRWoGK7fzWhJONQPrEuugdkItXPc9857RAd981bVEat0sntYYqYHOlAr0LnUFgC4phlznzeNpB2Ics//zNRb9dGpw6iWcsmybRpTkMRnCRdLetOx/v4wHJeMWhwUHfGKT/2PDANp6fPqBO+w8naEGYsTVyXVeSOGMFoPStCGTn2HventOPGX6Sj3oDqlOQ46ANGdT6uN6uiYhWrQ8BqIy76IPeAV+qCPupL/+aivI7QiLY081zdrJghbvWn8PlaTjEtgDHSWMFZ3Gf2Wn8KPP0LI6lFMfaOOQy2Lr8n/nXgBP89mN1M1g2hQJGEbjigoOSkyOzAZCvfT7AWyLzZvtWu9yUFrI5JuncbNvdEcO92RlqicpwK8UQKpRKlT5MSy5JAwp0u8fweTph+385QOTI5i6eyXTwZlMUgzP/fxuymL1CjI/C/zyv9yz3qr84dbestwnP3CoKEq/biP7pqwzugGlfllxJFBktV17g7XT5cxdjxry+zHzHR3Hjx/8C+baczGPKhWHE7KDbp+LaWhoVxHerRgL3w/XS99YdGm/oDph3rfVf7iETtS1XQEGcWANzKKxo9GbQpJc/LUbB2HYF++DyJaMFOHqYCC9EKw5wK79WExp9ZsPMeTIR5mMsAqRjxKDi2lshQcXHJE8mFj4r1EQkb9vaWuAWbZY/GQVZOIXoqSef2tCBsX4QuVGxUVoz/e+9NB0klCo5Cu/ZER15EXkxxBT9oKoKU8GxE7NA5lgstm6J9N86ApTBS5A0Xbmvq/hoEmBuD34Ot1DNNcmxmugwyZ5Pp1MO8d5PPMs8R8B0A22dybyrdMp8NsyYMeAGZyTgUV/5NZXEIapAPyHw3bSA5IAibEch1lz3zl97aATIVwJo5wFO5dBsqgUb+dkaHVAWxEGodObMfQw6RCi2FUlf/+goWgQdBOhLvUweeT2iT/6gx0PZdD1a0t+u0Oj/LakVrmk5411pVMdVNMWiW2OYfHsoET45laKhLitw5JxAIQkUWUFNbreMRGontGDAA/G+/dhX92A5gkdTcBN7Hi4yItHqVJdpX6vPvIpRr4lUMEa5zuLioqLqpN6ECk6A1AOwxfENMPwYP2EIpSn1KowzwxM+ObFgaqZ21Ay65Jgeg+LnZYy6y+lDdZW9JQNr28H0T5XKTgI7i8e829hTmQqKURi+sZaT/VJHWfH00j7uqClWXkQSGTIL4If0lXO/I90cNxs0ePQ2NPCqcQFKZPE368i9TB2PGxRkIJ8GiVpKh44kBu+RamL5uR3Uu0FqrL4JVBqtxLXDxDUJtzqiBQI95i0FmLkfuk6XLBHjegKYfovWhs44LW2EG5ou2qZR3zEeNuKDgeAzC7UNJL8LXnXrvmc9GEJ42OZJ0wgRdWB1G/5DHSD7Bg/fbUZqeBq61fvz+U6nlrLRMGjATVYwVRjqp4h205twSfEzxyxorv90OD7811ZiI+k+QSzm5CNuaHhNRTfIZajGIw1UWqLiBm+v3gW/HN/GRPz1FsQY6dUp7TJO7Db6jnL1qHbMNll7wYAveLvTweow2L93K/kv+bUmXyOEdnOKAvaHNrcGalcx+Q9Txq6+1IwgPSDxwDGDf/KhZPuv6jGu8wpE9tV9fi2PQlp3RUXv/fvdyTJlRnT7QeyWMu/VZLPeCjCe90RqfpIHcc9P5DiYQTx6F0lflPz0xkHbo7ChvIQJA0rPDJ28YH5xoml537gsTrBhpFK5sB/X9LkoBwuyBsWr+RzyZXTkv/LVp9UGD21RWigl+rmePIR7nOyW6TaHUYrtVhYXaz8mZQ2F3ni3Udm7SWofUesjtr7YJhPHA8YFG2Y9JjQGP+rSz+S91Wvsqmz5Nxc0aUpHlwFLnCMLXISkmT2LVOW0HWnKoIYES7Cs4aMet+8JXmADDB7TWHVUKUoO7ffyz6K1g+v5C+PGRX/zZmRIpeVLBvUgAnPhPANpFNv1GoZgaA8r2506r7e3umQu4lCKhUWpFJTUGS6PmwoBjJcU7jSgsrx2077IGBIZeaeHp/d0B6sft2rnU9rBKahSJUCPuk8aWorG7+AenRiB/PsT6dTAa4UieV3aWiJ4h5wGWLbvkFNODNSbZAbyveq21PB+zLsnlGTkhoWWfdE18gG+/WK5K0vjssubLcuzvYDJ4N7Pno5jYpRYNqIF1hZDuqTfTLutFYJtqgKan9uf+kGZkkjMxoaLcCe8As7rjMDRwEHcfPMBXa1rCI+4nIoSn1g8AZVg6OwC0DErpPiECjNSY9RoE5bUwKpdrFo9wWrQdhfEG244+jPgvVS3Mwr3/VrUJMOFIb0duLAiFCpfvBe5KdmZPH3djbpF4g/GGr8pL7ss4xSPz13wpyR0G8pYs4PWLtBH2HDwN2PAXDvFtAfIQgqUUbbLINYU/BYK1TgWYMrjgDziswKHzrqbHm8k+QGmV+hzUzFLwplNCcW4W7D5BXMSmGotJbblZ/pvu1qcF2Sfl6Wgckgx9OD5EY0g4tMczDp+P3+i7kgWtwQWiYJ357DrDy4fV/Jz67IjmQYMZgKFf1sz/6bSM/Z9zVpIfsy9GBg4oEVHN9TrIg2293LXGAyke3dcyjvYL+XDbUyyw54vyRndxqtNpA02NUFKSZTpiHxVkih3kYuHaOGTvwA2pTzt7BhcPmC6LHtptNzdSRYgtTFUulMWTmVfkshaGFBo3Jsbh0SGn+A9H2WbiWHNPpTDXmkMlLmC76qdO60azp5uqNVe8awwrctIU1vbbd2CdkER6/+peJ7lM4pBkIYf1KZQnp4ul0gy595LitfPQdjtNEJtNA5IhQ44ZST30eku2yLDDVW+4hDWQU1vjgTyQvx8Aw9TuDtLqH3Mwo5nvT+L9FmSs+awFPPyj7sJTymTKxyAA5vNMybY89fwFlolcmylBtzm9fwUBfCXHFxisuL2NyNmOEKxqjvohQAoOx4QasKfUMj7Egsnogcq6OyK3841lAiUn1+dDj6juR/wU7wXykdgPMLgxPWvTb5byov0Oy7JqkHDk8QLbStNEf/klYPvMiVx58CL2ydTenVvwrDHjrCafHtQ0R+ukGN4aLyNcQjmR/8E5axZ1r+akEljyBu2cL2lNFmSvgmcm58g43Sd9QLKbu7sfQO+hbRgg9acU3ZFB+lvSWKtXkg1wvFTwpID/yTuI/y8I+TrhE1OIqxyhACIbo1sDccyhRjmC6/mKWxGrKKrNyDfx6hTnLafE9seMizOrKLec1eciFs0V3sYRgCX3y6Kj26BWivuMf7gvzYh7P/872MVNKPr17z53oTYhqm1pUOOEZtgMzEMLh49zTECLrflmcJzaQ2gaV7FEDyfEZBjCaQ4jEHNdg53ymtyRqeexS/Kv2uSsuSwTwYzO9IhhDRDOR9nTMzhrzi8z0tFR5/Ax9dP0NUEdoN1IOM0wkY7R4ln+87rBrC3a5y4fYJRQRrbVGKHYBLTXIWjNAbGUZaMa4SmyP+VdsuZpwOsb7OcM0QSGes84+zb21z/n27m0aOCyjdS6z9kusvSw5zGvclbpgr7Iu3ahViCp0g9tyeeV6OpqiwsBC9GuCuzEZvTpdgDR194J6hopJENy/yh0kCdA7ObOV5dn5HMbemq7iA00iHyFKG+T2pMphUdOD8ckSM9hEHzmhjjGXeAPt8VcP8fnRMS0cGacVrUreOsIHa2u3HTUvd06pe/qaMjWEF9UCmMxBL4ZkaifovPJPjfMVtRmy3/D0dLjpFdnAhcaVw6trPl92etpgAyv9xMmul3tbKDhgM6UTft4N43u6b0AGivI/R+xVetiNwAInnCFzgcLnJDz7ANjzvdAxBAaKQrMzwgBL3OIYn/CVa7gBFkISARhAAAAAAAAA3jWZwUQAAaAEBMejkFxJPRTsrCUzlbhIXO3g+hGLkKvdQZLBypfvsV8mog6RcrIX2l5fP0gbqsyVD0mCXMvkMkR2NAwssXcv/cTzhe6APUwjyunwQylvGZ41f7ByzQCNmCQgH46G8G+H8DPtIfeAczpzy2RnJ2vDDwmJ0tiWxP4O/RQBuClsNia8iAvmO0khJlIWDy5XKCuHYJwUHOMYQsYfHV2kT68kKB2j06Yne0nONVne5wZ2viGfE4pJyLQTWOrzoer5Sqx3FR7CJ6acVB4i1QxsSZQuQkOEq+9OM6yIWOu61z71vsO7vX2ePDZ1wzcfuTrYhr1+awbJvRfS6MsfY3y3UzBqyluFDy3UEUz9FSCnQxoYpsU+nesnAOkVvlJ0JkcuewH5JL3dsb8vzZGcULSAIq/aAnMpyBTj8qO6GQQPNhqBtIXVt8ej5SdXM6XHUuaWPMTOzn99IV8RGLfdqDMlqCVPZI6Gp44LZwHP58nDJiJhKPh/8AV3x4NhM6tjFvTHM/g6dce3pUOHMbrPRt3XYTwO3xhWcV0v8Iy7Tg6/Oc7GlkuZSaUZenI4eE9XV9P0pgOkM5hJtg7d4zwNtcFC0tHkqT6fZ7uWMpGFcU3PwyR0wevSX3pXikoeMm/GnOZMfDMvdqgWHvT/1TD90a3Po0YJKWRBM6n/WWNRzxD6MQU7f4FDVsCKZmkA7VXFCXNoFqHeapF/wBBhnvjVRUpflY+PjDJ+QsY1NTG/0wQ9b6TzeJ55S4kt35V+HxUXTqOVBmGt1yUvcYHZ/2zpC1J+ktxMeaNy2gpjfU6X7HhyM69qzSLSgW2zt1/X8PsnltavDF0+YhPx6YQy78BNPiCpfMkdWXRZGX9nHMvt5bT11+92/qIk4Sj6MNTeRzj85rXP0eDMlnvV9RY2hoaNQmYf+3HTJ+nyvyeD4eSakNM2YReipV/C+NahBRi1jREw6ycXp17mObBeAQJ7Koqu8FaZ9JQieXQZlQEYh//2PH4sAvaLrYOEJKzq5eb12Ld5g+fhoqMun9sy7ctj0rQtENK4UySLi/9kZQQ3gXk2/5aLZOfCykfwOF/HdE2wrZLkj4PLeqPbxhjgIzYNcNoOeYUeOdIQvYJe58+l4J1ISksTidez3+/UfFJXOcbyaEqfdksxQoN29JZyWw8nMqd4sc0iytr4ikP3sKDKlBcgMRI6gPoBec2eXSqNYiV6C7DrNZixisPNBUFwYxDBNCHqSBVIusWdbQrAwn6LGEjA8K7SwqCkwCze/Q60wfoHIfaMcv2imQoXNI2MOpMf72PF5tx/k5FWVpsHcpmNmM8aCpLV1ONdQgFs74FFt+v9GWzKjcS5VQaog2RR8dnEZVSpOsjnA2HmIsATR4uL4eBlhVjzV6h3KudiOKmHN29c115ZLyehIpYVjQILtPD0UeuFGrYWQjXbh+h1NjLBJ2xOE9kFiphdDY485+yeEgkMDjg7/CwOpBWK3EmGFEygrEBSdpCOrHy2XtuThJR6+d1kSyRptfFzPqYKikECMPndyv7kkpzlk38KsVNyD0Rl2qY6mNkHtfiI35KLxO2JkPJoqutjuUHpAKUXl2yAEiTeFT0yUArHEPo3qPJleGZEFhdVH/KzGZ89ISv7EoubeswWONnImtJ1w2dg4VbmcKva2m1/57f77Zz4TplWlkbU1PBHt3Emy7H6z6ZtiGBiyjlS7z20xcbPP/LtomJvVv4mKEA7oc1WCuNKEjG3rpmAWfm5MqDm+lJKA943iWUdZz1nP83pesaeVdS/DjZK0afVF6PUVmoYfmgRudSotu5sNh2/QZKRe3j7uB3RAsyYMzHEWxxa4MjUYmL7CNI+2BZ3aLa715GKJ8OigqfZF64t8vMBtIByuED4Yo9aUnCV/1jl8bqcac0amIX926yGCtmp37DefxMKu4FV+IVYk/k73ndiKDrc762Ol4BV+XxNqLeich5ar4Vqfe1UPINeSozXYeCa0SFQkZUEgdVsgx1SD75+hKV5qjB4nY0kQbZ71n3UmCiDUxeSLm/LOA2gZXDSbNJtfz2TeiT8n0enJriVw9lbDdQd92SE1yGkUCZLL6gmfDxgdFzOd5ZNgVKA1Dm8bc0l1xE4htP9lEvtv3b2ZMkHc5Z0BjwXZ7PY7j+m6roul5LGruDN2zRsMl6RKOVeGS75cyw8YTg1s+NwofKNAHCgg0q2pr3JpDyf+PaGLfmrLyme4geQJ5YbyCMBBXNyUbhba0wbDkPxubY17HCW+XqoFvXGXI0CFcNXkL4oIUkEnmuisEwBhMWcrim/+1SzaoUq6TX7lKalRQKpVtu938Il/l99f5ieY5AMCTex8VSUSvJHPT/wlgNUFxSVSBe2l4s6OpV12hR1O5sQOjVcOBAo9nNwwMalJfP5qUFclYznVuAKS9HZgDtcnq+fTGbaR+QKeNr60SHdRDSJvZHs0imoGYIXMaTXJhvLGnLIugedtWKj2S/xLyNnkgO1XchAyXO7+H8rPlqv/QyxAKBN3UCE88L2fUt1KTJHM2IaEVDLj4+HxHwMx684aCCQYsWfp4SUxaHObX3q9bDo5fLxKsMakSTqY5P+/kk6FW2rt4ItZn8tq/ZkZrbRNDPid2swZlXH1qWl+SdBmbLr75Zqk4/5uFTgxtqelH5EoxlJy3UfPjEvPpJ7PrW2q3boM25R+dug7pYsLxzAfLBWySOfP/3pg0rJ8U6TjPSn9xodaqxIi1ncD5AXkYyCrFTduTR7Bgd2z9Z0D6FFWPQl+zOzj5uAzFRdMunae3aDGcoEjQzR5xVf1mrw5NjTK8sJc9oOJd9j5obkizU6CMOVuHfIl6Zb0lwpO9B/W/+D0QM9ddAX0oyB/VbekKQW/D6fE47WZbDnYS2Cfpy3hjw5RMLY5aT/iDRegbi8UP2dD1/BAAcPXShBIRp04rJRjdQf/6HXafwiyZMsVM1zK/qaY8917obglYH5YPomA1sLb2+Ks3Bf3r0Hc0Fjxyo4Axj0od+EgQkCsKd//6Us0bHKe5bmtC6YRItbvY2g9nzgwAiHOsoi7PPAKUHK3TeBCPkaD6LAvAkd9jp04S5nCZZh/x4e3CHVuYENnLg2nvuzI8jZ6LldfgtrmhmpJSObSDlMQ0M6bI2t7z34k3dnLDIgY7M9lkf60wMUTA/0pG3w/x9iuYABHqWWjd7rFjB0MwlY566f+OBD4KmeEaBcsSR65XQ1MFmvGgaHjwnRFCwo4T8ZukGQW4ZIHbt019FQCGymCxyFNniVlPEyeQb/mYpJ1OJ2sGJODJOUEkIUYju69bdQupGluXTB/e3wOFZUhF//teQjpeWYEBcx6gHnqsb0PpdMt4XkL+vyvXniqB8EzwJVCAysx4z2jX3BhbosMyrP38tqHd5nyBxiSfLyAcVswaw4mh6R6s+JZK9HMaFTh9URZMjHlqRC4j9zSDvF22DjEsFbwep3ngUm4YegckR5ggBrGSqmXnu2byrmGsu+3LaTXtbTU9QIt5jqAizMumzvpIi7MPvKwnuqZWZ62lJyErXj6r1cscdoFliczw3BDN5kbZBs9ttcJ5KHZq/AGEzj3TNPuTCrqxsSZGIw/xlfzQJoT8788AatVTCyDnsWhWwdzMY0kgqJyhGZGbbugqX6fm192W5EV3OyO0Rp4fqdGoUCfwRUfaD84/Xfn7leuZw/stuW/vQuW0PRx+GiXti65dcQ2PXxmq3seE6jILHQAKBJPYTOr4bzN5UBmbKZhZjXzIgu0p+G7T5sBDp2iwEPdKjaOf4NA6Cop6+2M8E7QjOpLs9uNRDb5RKpAL2pcD6hdUnJ/HgFwRs2ehYVk+g7qqzMUL4zFKAwuX2L6kaO+2Uk8HB5zfihHSJknitOzZXXtocS+WjyFfL2VSQP19qqibpuYAfkvnsNLZ+hM43esRnVvpZeE2tUGsYiaKW4VPtq7gtG7xTzPnV6hPKt0Qq/nqdzwKRhhxY6Dhd8D7Kf3HGQC/SuNnPGJMs80rS57on7Xb/ewQL3J69jFg5L/63TUhKNaTpzyV+LaqW2v5N9bOjLnihS6Pt3bBYYzNJyrPJJ9dVIpFaSQupmKiPrHif71fyaoz/KzvEAqsLfLPFaarP4lwiLLf1wCWdJi/XUr7me/W0IIVOAhUp98WCJGfNk5fcYZQz7/Fwm/JUhvnW8E9nCk+3G5m4wI+Z/h+0uvpHY2G/MFnTHmFX+Y/e4K4qzQTJm0BIGpgaeiElXZ06o7mqY8iHLNKQC/2ui9R2zDJC+YUSvulul1KZgRwtXJEAiiid+xYWgI8fTYommAmw9KnHJsBpOnl1EGnKFL7+o4hayFnZLW+ZuxTw+NbcSNKNic/XO7UibjUoH7vkU56WH2Jiz4KfHSVz1KvkRjMoCyCixvIQuOPzLt9UVJOxSTgfryv42Tkqtlr7lCI6iXFM7bgTbS6KU23Ft8RXKV05sezgEMmr5Azjp4/8e8b8PpLeb9nqrmfEsIY914BbnB/ogSVQy2jweAi5tzT1/ZMjNzfrh8hJSvu23+jYt6JV+XtlKnDpANvxcJwMWZL/eJb3QaAgq09LvrxGFBgRGW9OqyF6BK1yMLWLvSgajjiJEjWDnE1erQwVEfjT2lEIpHhwbYAnP/YU2KvIv0dNzPmnAQ0F4x+3KKv0OzwZem/DU/tfcWKFkSAbLwKgNsy8PFiHTeHYv2r7yhuTuxcFRi2NtLyfFGmqFl4GHF8jZpjPh4n0Hz+srp7si6C6GXexGik9Dccl7B+Pav4k2bjno/0bFBAeIrTsZ1dKl9fACizhE5bsW9/5yQAr0xJHa5GrnFbXApdDk02Bouqz1s6/jM9Zwv8n8bAQeIDYh6ilsBLVToEDhxUc/DeGhjl5fyXxBnM3VqfGf1SKMyh/LhlecfHWQ7Lp8HNH/rnwPPHwyXmL5nLtn5Dx7b51TM0ZWtFlz82xUwFjTnToc/fjqKqIkKmN224MstDaQtztAhCZkpVXKSiNPFBQU1it6yjHMPxosp533luEPLyi/hNjm/j4WT8On0IV4OdrzEGhHlleR2sMyL7pgMWCQY5LPYRacY4sYg8in29xtZgZ8DNeyHTMMKP0kH331A94Ak8o1jVUD82PDyCE1I5wZp03OvNPN1l/h9wXIUvdla48yvrCLoXW2TAbUk2IVwRb5n4QGIE1Avzpw4lBRKlG5nSCRLMByAlvDtub3eT2qiHQN/SMzlBw7U6pCrVJI0Hn6bgM6M8GG4/o1kQ7NcBYPcwvwAAAAAAAAAAKzIlM4Qq3pkUCNPSo+p1JLwmO1zv2T8l2Za9YZXLvBKYi8Wd9ax4p1k2Lx6MOy/9k2pMZdaqXaZlSnHthWociUHyF7ZVx8p/iHzFUt73lUiWogkbucMy2tW9JvN/cioF+VwCzcyAQ8DdhjOnpJpNkpDwtjJGsKEmq5Jimf1PN0EfHgJz6MZT1DD3K9CNrHFgyF5dJoMqnqD+FKeWhr975fJMpB/vhAOqM2RCbn1Lwk9zMO8u/2TybToKf/zZw+r1d6SNz/eoOGzbHmACs/N0MnYMLDBwBIPOvEVj1UvvWXtUvf2V+f4vZv7u7D9xv7gb7eGpukuv8AwoN9agtn4a2IyajWyW4DnVq2cWHYdbrsn7TTyWTM8bGca5cI3tnJBfeKRKNltUjI6gp36WjzvofvZeEzOFkx1FPDoRvNH7gOgbXXQKsv/D6TcockPYODYRHgKksEPzkwBPhaaqby7csdscZd0EaQ1ALAlUAaoD4XWi0E0SGNoRLmaBi1cvurEewa4aQCE2SXTg3dDYQXfIIwcARa7lv+Zdw8FucVAZq7RDmm+rVARA6YlXseZD3ELLtXRf8YXbmjMIE5eNwkTltDaIAlqU2GWqAVFMe5F+nU5C3nQ4apCS0GiCBV5663ltX6uJwZOXa6vgDmEyskFm7MEypCctKJjQlB80Pq4mtYhR4r7FiYh04d+iuMGT5aTvEALk1h8fLpcUC13dG7HFplHknafgmq89nhW1vIR/pB8tynv7QxiV4s3ZbHUEh/47Bicjj1P0dPITx6J7JRYRhQWsvy3UHzw7amEn81S/OvXQBxwB+XNh5swN3M+I2iPDE98XZbANbWgtWtjRZ8plQ/WUeKCvRti6/xMWm0wiTfFp7DvtlA1R1+An9X/MrXBqhqX0lq8LJUkvF7pWfHEImzuS1u6pziwFHYUFsKqaOshre3tC6h1tOnJHiQX8wrEr8r/8TnouNWpctjK98MPj17qEReJ/hfcvppFsAiUqWTAlCbmraus63sFSuZ5imeoSF8I/qiidTmbTkiGZM0fOi1V9mc3QFKqyhiz7ppyqzq3zOJs5G9Zun71dOgRppi/M7Ln+aWKcODrL2mg+Ga6wFlJ4vfq+0zxUpC/gxhmK5Yqq8BgQyEmgu43LqJJHElT2tM1StE8ws5FDnDETpL7qEGAki0SoJaslUAImStKS92CyJsyV4G38Jy3+hFxBc/4VTAvcxtM+3tkjvW/6ywRL8tGa7NPuapBXgkUIFQ55NE60BdTyBe4VAUDZhYv5PNNMiaathQAAlendo0l5Vm8s5429FhYToTwm520/SWtktjNgwvq4Cnpf2jeO/H3gYTaT0NozcEcsPxn7nWui290Nfh1zsdmW5WL5By/6yRy+2DEml7WPyvv3KVNto2yFCsUQJQnAK6T60D1jTVChiqHcFZzlNl/DTJdcIvu1Z3Tq4Pj5nx4EaDbRjhIiC/YLYBT4hrUfgtM0zFbjDeHlYTUqRGw5vLjLQwwAwdUn+aq5lcX8ar48UBwsQ/X8XsqrJ6Zc3X1wAx2UyoDIeW7XfDPpBDGjslkavYmU/D4VDDO4SRqmtqAAr50WRLeUJUDLYHilevYfTG6CWeM3j22Ts871/TWPlirAYXsRoEbk0eO415to/kuLdKIqVcQZI1GFOkilA+GLDvNxH7/I/dHk/h9NnwCulOoJ/WN5oh2I+UqtPtZoGlEooCN7bvSd3buO6WLqmdI0JV/ZV/PJxCMX6fCLTda17P6MLtlwc7rA2gMr10DQMQQUcsgWklWZz+TK183aTJ3wigsmNsBKvMqfgNYh/dFzvDFB2Jo8UKAYDpo3vIQAatHD1O/i7/f9Sy3ja6zNzlc30nAFBixaJC+7rTSQPvaS9WJFt7Pdaby9KU/tLakK/DaMa6t/EvuslHl75J2+r+U835v3J/4jahygM+IuDF2kvVHEtZZHlE7pDX0rJhOAErh7OBBiwlErxogz5vu/GRPs5aQ6BSZCMUWuifkmJwTNitMSCJAycgWsa/zu+6sfImvteHfigEKATjdM8Zx+ggLqM5O6hJuOEZq71m1Pwp0e0V2WcAxr1T4guDtjR5agBw8DabTDBSzKOUHRvNSUM+VStrYSfBVgYrwOiBp5GKB0JmKq12yTDaJHkysHaxVvDJnQ6ylZfmy9yHCONOLXGVfbZDSiQFvsNAC/Hfsepxuc9jjMxwQqfwoYZIb9gRj+0DyXHJE0WDXK1dBvWp9JKRxHaQQqQfFZhfP+uEWZL8TBGvr+kMee8oU7ofeGttvkCKttdYJyuPN7VQ3KkjwfBjfvHQzDTt7px0NUiQDg4Cowh9/OqaK6SkILmWWKFAtdjJDyrmG1DPrFz6i2/aMILkm99TDjWEW5ixDmATy6Y6JwrQMmy8vDpNw/59gY4riDvMP5HN30NM/wmOOt3MqCilN1WhyC3h7Pbg0nbwr9Mfla6UqEWWEPFwRi6j8gO1kchnvMUQbih13UlS+JZ+3lqDE96d81vpw+rdZCfwzl0SpLav1evgCE5KYEtNbBov90et+PnYxUBxZJSOYQe0H4H4t8x4DwYXMUuV1yAk3C5wut1QZdgOMVtfG9/BVV+jJP/1/18dV8K7h+8zLdo6iCM3jBLFHzP/4OJIGjX1Loid8RyGfFZ3Hlc1YBbb7T3sAx5jOAKJZwnJkWk0+O1RAsYSm/bhKuSb35KTRflSHIAqyNfppnlx15YcN1jP7g09932lMD+/JJMP2V2cGbd0rXUt4k5UQwA+RubmMcIrXPxjaWiTvs7cC/98wwd66gW8intyaI/9keNJ+LNr6I/dmjc6+F2Su4vODWYRns438wrXw3iOKWEvq73QKUZypqy7yJeD+4itX6g2RZm8IHfuJVDNCE4m4qgu6bo3G07Fs4cf++lHt8g0sVVAvpKSI+vKlqrjz8LWMqGIxQfqvPzE2JcOIugHH/eRzG4NReStmIBH3K3iAIC9TnNKGhOd/Ny4ZifSO+NW4WudwZk4rWnU8FgKNcMUkwhQe0Q+f389RVjOI0uSqXB0OL/QV4DE3sYKYFiCU6AwAEi1eQ4B1UNn79FG3QenzM2wtmPBMEiBNmNrx8wsAPM7H2392U04XuSCX2aTOg/Ne1tSIpSI0IXw+7z7XMX8KjDEmi/AK2REbuwJj6eUGOTzrfvhE/ebm6OGz34VTBXG+6J1KjCBEa4r9aZYw63SFvtB8nsa2xWDRrEDbPFUB7ai8xfUs3OtxKkkMj9t6zvbCUolYyZkzhJNnEsh5mE8/6MCD8ng5eMOnbaF2xt07gdClMUWZAisL7E2X8H93bDEaL1HA5CeOnAUchjlhEf1rqLjpCc8SZc2z8EdmcJUJEumWnWM8MaR07O5PEWv2xmfVf8OqkoceUzcJw80Vbd4MFi6Qw+qM8bNb04IApzUTRdmhafD4XVYT27+pV0T17TkCPr0B6nEg4bv6Bh+iaVzLXWURu+2a17GmjMWuPJJ5jNIXBiitbPoEJfJ0pQh/nr/S8b8JolrHG8hNxgnANnqJtOpZ3EHLpbx5XnB9yaGa8kY8lTeLPrtdxzdu/vHyKtdVYiXrzbnzeZ4fQkfP5yQmussIYEcCeNdK9Nua4S1nP29nfYnsLmZY0Q1i/3h00UFjb0f00jSw561qMtWfwLBorL9/e7jyl4li0rcEQNotlNgx9iB8V+fKkB3jqaskUZwByjAY6OaIhkgHVt5641iAnu5E5i0mFY0TkBpAW+Fpnzmh3WJPR6ZrNpewfC9nFqFL36KZUHCjj4u2FZu5f6flD3B9axoeLM8+0vdPKZYwAgRh6ALbb15UKf+J0QiQOSX6qACM/Vpzj3ZRj0ZRWFjoF04jjOLcZyqhG8RGWJTKftusg8nL9GNZRqGlaLoXEOfvuE8o6clhud156TAXYdn97tl/Noe1MO4stO4pjHD620feYhDaj+WzLkNJT3G88Lj/H4tekPm1S7joG8uYedeadqYSHUYlxRs7M4Emp2RC0aSU5xQpdMLONNquWIOMTt25ESVD6ZMD2U2u+d0YKb3geuzdU1PNAIv+DzV8lIFzGeLFI5w0ONsXUOuSSmPMioQULlF+1xroTAf1gpt6CjnAJvPFeDSvQEsp2N34wFSFVWkez5wg3erdhn0Ngsli+v61sDd3iranApOeEw3HsJlNf5hDCk5QK+vazwcNBwozYvA0F2+3Hq8skiYuJrOZuURPN1UE38WGi/tGoGoOCqqMIU2SUHkEmQgfN1dMl9dzodcXeiVeyBMV+C25UfplnDMPKbGT/vkpS2l26e/EPHlAYYaepxgu2dhDZqRlQyST2t8r7VfKLSaGypaW3/DoCKV7vmB3+x/dPoLuq+GERsHGM2zJ8liMQ9NkfZ3El9CTZaCF5TIF+8gBbwmUHK1gfBcHoMv+mxur/+XQY7h8GqQuyOqbkPlUNdx+PAWFG+lzjZGBLiLJMnhPSZDgI1EBQtjBpDOCDGZRA/GDb+BEDADPhb/2spoPb1FYiN6PcIj1B1Zy8LI3/ro3ezVyLDA2YA1SAe3UfavYyFDCyIcH/6l0bXSHPBO4gGFgnG6jRz7UaUiESjruZGF288+2YOpMFkQEksnedbpwJOTKeyb4BD8iqvAqbbT7NuQAOkoUfmXTb59seV7KyP50/U8YXfT5k7S90S+3mOp7eHnod19shUXxHFPub15DYupjQADRIENvx8p4eWZU/X9zMpEY4WQk9tK1p0IT/2uWAebFKXYUgrnYtHy75UJNBCZEWeHEkfRlrcBD6mdnGvn3GlUtHjxrPOrzzH9MwuX3DWyolyJ0Ci5wvhypKLErBIdLMfPPrtAapVhTkC2O3Ylo4r0ZdgV/cAmlp9iLlwiLHhF/EflDHn1mtDenwMIRanUFXMbwiWIG3LO0wVNCB9tkG+q65k1k2EiXLc3qI4dFuIb8AhXgFAjSkLt+hBYpa65C0vKnLoKuhiEtOJkxw0jnU0R4wDk/vAv7HgYVEVh8I/wyi8X8v2NZzzGtKi+C9EyGm11fLstybxlRTZlpn1V8QrStmKyDqVITAFc5TMMIafgb17lFgY3KjKP8gzCxHdBU0B/Mbj/wJw/j9G/GyEc0TrP0W3DuPu9FMvQFiTbkou3XsG6A8tx6nhwwKnDyw4eTNEuBxf+cbYbV9zAQTSi7Lnzu5t6rxAvb45weAo60O0Ljfigqu4HFj033cSXxjz69CgGWkpa7PInxTIYUpmyS+T72NuQ+4glSPzPWZyZpy6WNtyDZzIHfO5edePPLcrrPY9C9jZZFwQ4ilO0JICZVv+1fQkHnnicFcwh1A/t/19u2ZOvRz+DduSW+lpZx4jOB/mv5OXqcTGrs6xEO+64jgZgV4Earx+dxbEGhYbwAUcZc9RSbbS3v+e/Xio67xI4UUbcodEbKwtr9jKV9lZg9wAAAAAAAAAHRzIFHdC9Gsh5JwVVdLzkAttLek9O5x/kfgCdUXVFhHN9cwKTe9kDXJ4GBG6PxlzFwsOJkylaXy0nLRK9vplaKBWc60i5+8PDqqsE/eS7qfv1HOS9+UCC41BhZSlLTIXCIqG0kkHfMc9arKrV1UEOkDnCf/cuLvQL2gLQNvpFqyfT0Rw0jHR0/20woXV+/ohJB5bFYgSO76+psKsl0x49xttZPmBkjryqSXpPTPNw8S5Nnzmmp+TjL5Ef3OyOypWSptbSWVYElzbG2MkS0ungCclX/A+W8XqTzoG1NwpXJQ/3Uh13f7WzR5REwAAAKecJWpD64uWXkf+zYMJADfBRoiB0/1nj8PVP4lkd4IOI4IutGaVwNgVuc7vbm17UbrkrzzA+6m1vM0BboyNdM7EbbPkJCtANkJXsXUEd/1RnY+s/JD2Efxgdr3BFhLaXYFZHmdBAhXCJwiR8qrzysX4LSYl6hkF98nnb6CCytN9fbm6/vsgZEXFA8K2+5L/H6WvBQ+xcv1iLZ/0SuKBTMAAAAAA==",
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
