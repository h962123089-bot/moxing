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
    // 组大图标（每组一个大图案，无框透明底占满图标区，深浅都清晰，内嵌 data URI）
    const GROUP_ICONS = {
        ai: "data:image/webp;base64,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",
        streaming: "data:image/webp;base64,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",
        gaming: "data:image/webp;base64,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",
        social: "data:image/webp;base64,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",
        dev: "data:image/webp;base64,UklGRjg8AABXRUJQVlA4WAoAAAAQAAAAfwEAfwEAQUxQSN4WAAABDLYB27Yh/787EgmnjRGhwG0b5RjH8Afdrfr1q6L6JCB3KKBMeQALvHqwTYJZ3jfU+UrTRNvYBM0HzA+hzzHwgI1EPplmhxLtbZfar9UdFO2LWOoxH6iH7WTzLpqSA2DBQwEtRVkqrZax6EhYI0lmhtbBDzidcvlDfHePII1TURWJr2fTC/71AFhcIPS1/0ZVW+UP2nbFcpvtuxb0ljPj0ZjticpsT8yVMrMwzDxBYZjNzGFDmME8YebIjA+YRI/FUPLoceFInrG8u9dad9Wm3n3fq3v7ryQiZEGSHbfNkvDBQJIBAiDfLo7HfEqKbFu2ovf5XwgCmOIBASjpZWABIUzbclA2ykL7/jtrrz18EQEJkiRHzQCyF/Lushc6Tk+85N/+4z92/2f3f3b/59/+Qb30D6YyoE2PDjVoVRGhNzcBGvssWQjoKih/Bqd/Fr33R5XU/kD0jV1gI0iBVkr66Bmeju+9e4JLqZ7S8iOgomhzrDVGiaW//0/ks817QPdWGLypngZyVH8vlBa+eu1y0GB7YhKjudOgLGY8Tr6R/l8nVvXUY2baBvJE5APdWoORbbYO2z7+wPVfmXm6botqrNWKr/Th/AnKiCilM5H01Ei4oyW7iUKgpYchUYLvgzOodVu98juXvmN4WtsZbTSEmiPa0M3ULH7NPXs1bC899qVGaNsyeuYzEDyY4KJQd1nmPLVs47f/c9HcDi1hkugCdVApTF9GaaAWeFo5pFXvDDOcC21oKfg/fZlcodfqb+Ra/3yfpW1RXxz/1fWLZh6KTi2hUt0kXn28Weg6Fb8/9cxDWg2OB0+dtpDRfSdD7rq7lnLS4BqVsO2lKx+69NKjh6e0t4QqL+x6K7nOf3FKl/XIQ8qYO9qqSsdC/8J8IRtQYWgsBMrdQmg0hO1JW3H7j+a+a3Aw39Y7ehNlgXJKTH1mb7Q+LM7ND0ROzAY0mNVIRLdb8D5Nqe1yNP6L66fDdLT1XBd/r6exPq0qbkRp6OYkSdmABm8O+cg/nY2WsOVPex9sR1sveOqm8C3ugd809t3suglEbTag4a/E11NGHFvw2dMDUB1tvdBl0s/EqR83/bH7hsoHuqUGEyko0PggVI6t1+V+wnLsx01pgXMTaOnJzLGUmrqZAg8y+qU2LQl/edPWK9BGNgmogtxUYHNEZ/DagAp92/hwMywaB0aa91vdJ7yNgGrHTUUv0vTPQVjOcjS77okHLiyCaaTnairUTrYTUP24qeAPtHE6ow1o8SHKuEDT1RQc+mfyRcpJJwKqGjexnKHJKxux2HAFW0w/fgTw1i1FLnpEnQmobtzEkfP0u72QcCXlHnI88LQWfRdRoT/yfwBVjJuYKklGK94ArVlQu58Lju6ZdkexT/s/QHXjJp6yT2eyxNIYZkuIp388UewKtQaganET33nyNLo3DAsYt0I3fCsBqho3cbU+TzDYgBZnUsZ3Moskei1AteQmYRswwUWUkvy2HqA6chOLDVhcdBPHWQDVkJsisAHXkpfGmQDVj5uYbMDiotvwnA1QvYpu4r5X+tO+ShUT3UZPGwBUT6ObGC2QTXvpAnhzkEVNgLL4kmAI2fgJ0MVEn8HZBqCM7g2RpnsXxFCnTyJBnNgKoGxPCEdMermQ0U+QFBbd2OdresCu7NT7BC/OPizbTWse0Y37wl9f/XsN3xI0jUPqXwlTqEbPrDtiT8i27Q9d9e+wQJKZcDQPtliaFjb/hX7vrn6jql1rOPwp7wUzfRQWkSBIxvkykkq3OPQjkpFoU60g72rwj0ai8OeURqo8jsHPJC0Ov/0waBTEYj5MSloffuxQ6OoOI5RJtjiFB6Nqtc+zXPXJ0TeWBcnW916TVHQcjb3rIQiGXyEpnKz9OSmkvckHwUPfreg4Su+wnCRL+9KBwrSnwTvYKlMIx+MsyRbA+RGYav6s68hJ0k0nF8/rGi6nOls6hhX+Irj7ML6X0saXd1JKsnQTQ8K+zXUqPa0Y1HZgnWgj8Bj0QZibtmVx0E2E0M3Rv2AMTp9wQW5vElCNuan4t1V8+IcyLf1uUmECqi03cVTs071jq8WLmictwa2UCRNQZbmJA6cRH+Y3ofXQCvLCBFRTbuIpWl9h63Idth0I3VJSTnFpkCWgmnITC/g4lUCTO6IlIQk+TqkwAdWTm5isygfIcxWkB3Zou2s1epScMAFVmJvOCd12nOQbcfYz2A5d77eMA1RHbuJK3YHbAhu+AtuhSB41DlAtuYnnX+Yzjjg7DQYd9rtxgKrITVxYxAd/ese0GABAVeUmRujmaZXtTAgQAKooN0FCN09rc+x1AkD15CZK6JbRt3NOFQKganGTDzl0EyZ0q9PlqHUcBMEAqFbc5PMMW0zo5sM7ckuT1kPLgzQB1ZPoppS+m9OikEK3RkXpwjJKQyOAUlo16CbMXi0ndAv07D5d3KvaJjNQCKCMbrTn0bA6qNBtMUxkzJj3Y4dVk/WR4OMxFWZW6AYTITOcqKqJw1N9XOgW3SUyo9HKOYRLtXihW5TKYCXsEd/MA0O3OJVxAwEE78wCQzcsEYRvRMYcYuiGJbJ0borGTIWdXmAV3bBELHBmYT47pj5HnKIbOSJJvwSHWRbv8o5TdENHhOEXUpgrgPfzim7giDz+ScGLGYz6Eafoxl4iEv+k3MU8Bncyim74JVLhryp2MZvSg2zXi4y+Axt9F8FK3AS6ucWULkYSfRdZf26amWPYrtZZ7vx9UICy5yb8rdgNQ5dgiIQ8N4VNA4ByWMOj1P/yiT7310wp+kqpc9PUaSUf7oEpR19Bb26aq1od92ys0xWwJekra81NghPZMYpuH8oBGqCkuUkOiwIXfH02TFnGSvTgJqZW6mY+0W1bH1RpxgoZc5Nkin/Jh81TO/ESTQAq/TqMCoPjxBbz+pzk4QFKl5vKCDxAeXMTOXQLb4Zh7jReFyagNLkpTOR03UeHbjQr53ocAFCO3BRcfUZODoFDtxDGhqCYBw3dIU5AlZ5ummn1godu/AZ9c2U0UQKqVha6SfV3TzdNtNqhQzdHf1NaZGXAyiOglKndXuAOcftWR3rodhH/iTDCSyRsFWjQ59Q/i2cxi4DQrVRLhHgaH1Q64SW8kdJoFnOJCH2ElsgR/Kg7mNy/EW92xnwQXsyoZBBaIkoyX8+N3/pI7D8oi2Yxr4jQTWiJNFHrg6KPk+BqSuNZzC4idJurCBQ0qjbvGzcDaPCONAvlXsxR41Be0W2uIlMyb/9YS1TEkcy0J0Wvim+Ihw3m8IpugxWxkmbtpUhi/v5gFxbH1mW+iHk1r+g2WZEsGKf+Jph4w9VdWUVpZdYWP+IV3QYrwkXL94ZpRsUaZpMjYbqJMT/lFd3mKvKFCag7EGccjaFJH+TpJsBLHVhDXkb0SQKojL4EU010E2PQ97yU6BYFUM41rA8jbqJ885+43QcZ0S0LoEKTgPLhJsy7P09MdEsEKB1uwsw5fBMebMkT3RIBSoybhM/G3Xyi2+M5DX0mQKlxk2Sfr7v4sCynpocClAk3gX78HpzxXequzLnUpQKUCDeB5gDiwxU5txqpAKXCTZgtP0EZcUU5Nae4xQKUJDfxds26mLFv3EE57X4uQHlx0xwI/Yqxz9FuOdU9GKAUuIl1Wscnut2eU92TAUqEmyDqtPPGwIbRHBf+ogEqmZtCi+saofKe0QdyUpwNUMHclLW4bgKbV/MhvD+nxE0DVJAmoGK5KaPRHNdlwkK38d2g4ilsb/LlJaBOo9zkGsxP57xPC90mpjbTHBHX64QJqExuCmHbkZ0vvWGhm6M/WRMV6zYqTEDJxTE4RZJuSukTOX0A40K3m6JKtFK1TaK8zx/FskDbl68gLxiuz+l/Exe60edh4krwYdtFL79zpfLA4gbBY47+O2cygMDQ7bTIlF+Dz4rKLs8OKKHZrU7ZLncsZNuOy5G+40I3P3k0dGyq+69Eb4C+DSPz+6PkBI/Nzen9Fxi6rYxxip+l5AT3oyV2jUNSScbrOzmdLzNDtwjL3Mnjcq1QFq6CFbKx5Mz9JTktbXDoFtuhT8oNCw/09C5KCdzjyzkVFRwNd+76mhu6Ac8/oUzu17fwfzN4PXm5VL4vZ/RPbOhGvK2H3ZYFL/brKAx/KbsqpGKRbsnp+J0cugG3eaUYAeVpnYSt+T/k5eimWPt9a8iJbgIA5V48CUZieJcY3RTx4NsNzKIb8ixHQDlqNMQSw7sE6aZo8X8kJLoZAFRGF8HKKyx8vc2TeEf9nFSXEt1gAFWnICTB8GNGEIELiwetihen8opu3Hf+Y9u9DH7Kj5nkZI5dE/HkLxYXy4punCWIBz0VgkxzxI9ZQr84WggbL27gFN2ihdJYRUJfbuTHaV4GPjx1eLSv1DW2lf4d/dmaeH+/Rexy/MNmdeBfWFbo2yM60oHnCgO8jo5EW/XfJ/dGrxa4E+9K4uXLdRMppm0NbPhWrDAYJhekMJsdFj8S5D1G4twt5jKKbjNjLXlqYIkU8RTClp2h2HmnD4uxjCHU94buSUjwHbFT4ege8PPe2PsFwd6my3eIkfYx6g+MrFMfIg1zKRWcGFwlAvm8mJwc8f1C/MFvcBsf1sUa6XpdOwrYgQ3e5iRl51vgmiM1NMb4SmXiXOPlx+D3Qfi1NhIZPeUp8oLdLq5gSiu61elS1KI89jq4CChrld0Efj1PtKvH+9TY+CeD1wTPVsrnwkap+Q1ePD0qNPRO4yGSPPQt1GIr91cwZnyMnrlodeSv0V4UqSnBjXptltHgeUFkpd/ia3ytwOQB8UEZPD666uh6wfm/zpSs7D4+AmplmUU3g1tEp/l/Ymetxe41kntbi9sgQJUWUdJNkz+A3iiYDxqHjrV4ByJIQJVTdPsUbIx0k2SkS0WzwWJEdtjZCGwZRTeaHxuUHloiOvDs9ppRsrc7XxYd9kmnwJRPdAsTR8bX5fpPklnvJ4eEc0GZ/rskhx2HFUNal090m+yDiizSZa1T/ox7t2Cc/WUXhb0VSdlEN09L+pWKK9LMumikq2EiKHevl73pOBe2dKLbT2HjitQ3RpKRHoSJouJfIzrqcOJ0mEoX3QwWi8768OQ0o+Poa/CYaNrXDVhV4aKPxZmSZT5L3wETCemyl+zkL3+BqW4YnCDb5l+NJJrkj3hHgvsZMFUtumnssdlJFvh/2CSiW+/virozSEfBVLPopmzya8ljfmw4IvtHJeZeUetji/wswErtVUrRLWnSnqJ0U3f3H5kA5WhUyxs/ryij6Gbx6kyS81lbv5EKUCl9HIk0Dg9UOtFN6aGVFB/dFAtQqZMmoBJcyCu6iXFTMEARBwHF8HxtnKKbFzeJA5RSd5NjFH28uMkdoFazim5a3GQOUBoHPOUDo+imxU3mAGUwk1d0s+ImdYAyGAlMCGHyqOVCipvcAcriJsYRf33LwYmb5AHKqpv58NTgcnDiJneAUhh8ivHhptXJiZvkAUqhfyvrdJdK3GQPUAZvzBwb6zSCoxI32QOUxQd4RTcjbtIHKINrieu9/FMN1kmIm4gANRGECaiYp7tcXW66KRWlm9jnZGlkzixA8XNAD/GxTncrReAm+CI3kAkPA1TUjo4kc9MKnsckJWUikwDVrxS76MaHC4WRNOkmfLblkQlCQ7dwOLRltiuwcwQN3ajBOQzv0rry9G1QxQGlGF/5UJ9Wmmt7XHFsNeMrYaqzb5sBDgNDN0fXwlRn306FcIQYun0Atjr7NjuEg7TQjVz2Rpjq7NsvEY7jQret/VDVObZFYnEIMnTzvG6XxeIoYOgmfN3GeCXmhW7CSzrzUxJc6OaxpNkUoGihmwY3qQIULXSzuEpLFYAyuI9RdBPhJluA2mLnhlF0s+CmKgClccAkq+hWEXRTF4DS2J9YRbdqoJvKAJTF3OA4RbdqoJvKAFQNl1KdU3SrBLqpDUAZxeaOtaeHG6JbFdBN2gAVi6MjVUA3FQKovrV8+ANMFdBN5gAFCN3mwlYA3eQOUFGg/HRTIYCy+BbfdJdbp0GVnm7SByhpR0cmB6BKTzcZAFQWGwGlVP8SvpiLa7r0dJMBQI1RbASUQh/jdJc3wJaGbkpLRjfxZubh20JgAZTGkROBDRfDloVuSulb0bwDtBxkFqCs6MNlnwrDTTeNVrpE8/jl1HKcSYAags7Hp/hQP4kTSQvdZFBpJFMORY6W5XuLYXA7o6Mj3B5cpCRQ6UUuR5P1lkQQzB6MpIEMKu3I5YCy3sIIiW4ZfQ2W14OXqljSEVyOKestj5TodgUSZg92KmJJU3A5rLC3SCKimw+vgWH24KgilvQllyPLekslJLodAF0KD6Z+FmmQaYn6BKyA6BZobEgpZg++qmVJd25LmqDbJBKi221snegh+7BMEbs0gG0JlHQbRkJ0U4bPg7vRJsd4P8umJfMWGBnRh89xHVqTqRtAibqNJAI2x41wTb5yACXqNpWE6MbluBSOm+wAStZtMAHRjclxLxw3dQMopfoeYxXdmBxXw3FTOYBSGOQV3cpJN5UDqAS7jROn6FZKuqkdQE3B+wOr6JbITf0ASr+fV3QL5KZ+APVpTjfXfmZyUz+Aev6AvzEikpv6AZSn9SvJM4puedzUEKAC8YpucdzUEaB84KuhN8sxjptsAYp/ulwu0rhJF6CiR3YwdMnoplYAJfkYpdrESjdl3dJNwgCVxY67YaKlm1ZM0UYbSQzujXzP6BzYOOkmTxv2UrrDPxj9QXJxY14BGHyaMtEH9yj9sbDDZpF86OUTu4+pcWI0D66i/wLekWYhXtDzBdZ60/rVD5ELMTzBX4EXcHXE1oenNUWcnFbo+yWRF32CxZ6xSz0/QgyOjmjgjOfJCT3BpdAO3/zxU0SLH8EWMzxx5FqJ3dGz0EtIOH6QSF3KNNhxlLwXfILXHttcWvRQzNPHGjR4b8r4H1xOZ6O048cJnvEUbWRwKVMpHLec9QY4OFdFkcKOnyi01JOYHB2x2PP7RI7zwRUrKIQdP5Qj+vVGYlts41dK8yQan5mkjPfBLSudr+bKeUcTb9mJuLY6XYwaEwGP6U0bkPPBRSudmQiokNFjB2I6m+6ZMfpZnrTagHIP7toToBzRNTtCc3r5yDjbtGm1AaXopp4AldLEu4ApuJJSMdGNwQYMMnRTS4AKju48GkZBLSMvJrox2IDkJeimlgDliL7R13oZWSm41huDDfg0OX66qSVApfT/r2o5NRpHN2wUMdGNwQbc+38bsZjpppIA5R39+iAkqu2/FStjFt2YD5priBwv3dQRoDKiSwHbVjjOIJ9lzgUm0U2gNyDeOEEpJ91UEaBCRqvfAaPRhp+Ov9hWFVLnPZvoxjrv1ivuoCyw0U0VASoQ/XPPzrf7Lxs8au6nbr99e1tUl2U+hO5FN5nWt/+LjVhMdFNFgHKUfhXd5fl+w3MvvX7l+vYT45yPxstHDbx/jFIeuqkhQDl6ckYjWt7tkbbWtJWEHWbO/Nb1S8aztvPTaAlDF6KbQKwEh99JITDQTQUByju6Y4+uGxytTdL2F9lGS3jt7Q9Rp5YwhI7PUyATC98N5ArTTQUByhGdnRTNcWWMba9dw4ddeOk9K7e2FZkXg6inG9pgpGEDFqSbygFUJ1tP8RhsukNDiP1mjlx/01PjROM7Q4l2CsfeTS68EN1UDqDabT2rWG9ZtW0/P1MH3zD3c/lNlZQN6Lumm+oBVJutJ9JkdWgJ8+uKlA3YNd3UD6BabT3JkeXGdnGypGzAaqebBG973tBi61VCBvR/o0Ge/96o7oNzUBGNjW7+1oMDoKCqIrdVjw6No5VSBF/yb//xH7v/s/s/u//zb/4AVlA4IDQlAACwkQCdASqAAYABPjEYi0OiIaER+VyoIAMEpu/CYzX5AP4V/VdS1hH+J+/LMeqr9Z/Iz+m//j0JImcw/s36tf0P/rf4j56uB+fvq/3Y/m//F/wnugduHZHnM+GfjH9q/rn+O/yv9U////y+9/89/0HsO/R/+09wD+Lfyz/Lf0n/N/+r/P/Fx+x3uA/o/+u9QH8w/r3/e/zX76/Cp/cvYF+xP9u/UD5AP4p/Ov9Z+fPzP/7T2BP7j/mPYA/i/9a/2P1////8TP89/xP89+///Q+w79hv/B/nP9h///oC/kX9O/6v7Of/7/ifQB6qX8A/3f/k9xX+Af1D/u/n/9B/Vv+x/ht+n/k5/jPx1/eDu3vWXtv+qvwGZ/7kv5d97M8PYfwAvyD+peaR892Jmvf6v0AvVn6T392pf3y9gD+Uf170h/4Pgb/Xf9X7AH8W/sX/h9ln+4/9/+d83H5z/jPYC/k/9a/YH2xvYd+8vsMfq9/5hpbwAkhSEloWyqy0LZVZaFsqstC2VWWhbKrLQtlVloWyqy0LZVZZGdYjSQCONy9UT81O88xYp23w/AyHfRV+90C0wzTM2cv3n3nusK2VWWha12qy3I5RG8HmT+CYjvGOgN0tRFPOqYjo6WVd3XdacxOM05lKFTCi5s5Ydq+gkhSEk4EBmI0mAYSDY7kn7I6YSDXvvpq+lC1iid0/J31XGNay0LZLhh3rvdujsNgAkDjhSJBrtKAfFPkXz7iP3R4Haln9hlI//A/Uza6TlS3fNaNwd75ZNTHmR9IEmseY6YxNUAQHOM0CrS2VycsTSIgt568Q8j+FkoJjAAomtBdY6Bh+PoOdd1AUtV7g9wXzZxa2zvx/tOb9f0AG9BCZiy1OnRTMuluVih41/OPil4FK5LF3ipMACIUNmqfyZXxHyxKfJ9nwoYaEwMzsmrMrh/H4bxYDyBSYJPfbEPsVfD3xhOLwQe0hvSilDVE1Y46Gi4+TQPbqXtdddsWsHptbQ8+YdeIa/dwkPwD4yJT3l4vRD6jf9GGGR1dkrh3l+QZMW9mnZklLIyZbiMoXh110JkwEAd7G1Jp2aqC+kG1hq9ARnNSPg7LTkK73Kw5n07VAxfx7A1ir1GuJHBvqxJakrOsVwNR7+CBoLPY+Q9ouMYK2mPl7zEcFCAHwPpUGwi8ZDvCHAwpPjleKu2dTopcC4ZymJhjQ+0XFliCMRs9n0jp1aIlBGtrELWGfsGd0zO/KXiyCxShxpbpQC+EnaMqlu+3kSEsQgU+lsiJ0emPaiJgSsxZ0CGlbY+VnkwRgU8ry2VWTnF4Kv/rvLn+xZQcbh7EvektG6WIMyNhYxcD5aeaxL8a6Sy0aNahAASQkFf+JSASObv2OghP15QMcBeu0O4tUHMxH1o3007JC5OA/uHZeS4q6QKm9Fman4pGID/ZbpivBWdMR7bUQN5N9i8UxHHzjeZZcULZVZZYCCgnZZxBCa/ZRmK1fAiv74pufX6p8IaDq7FO4y9VVBMiy4d2bKkVRAASQpCUkEI1mWE1B/cOy0LZVZaFsqstC2VWWhbKrLQtlVloWypIAAP7pEQAAAAAAAAAaKmiuXEzXIOB/TDnWB1krH0aQ0j9qSlMpQd2tKyF0rBKRebDolK67QhWoZJ70Lyhz9KUpjZLQ8Cuvs/IJ/j2YF3AYPhcVWW1fhK9CnKI5dasoTSBEKVqNWiIRzexHwXw/rxSb840ACqKH9RoqccdRxO+d/i8XeYs5l9J3qFWTex5PkKDqtGkh2PNij3nz4yvlMzqrjdL0KXpnRHIeAki4yJoIus3yJzs/qAcTsyzXLXGu9AcBQQKRgvFb057abk4TN20wWp0cO5IQN4byn0GJc6izo7DhGk4bqe51WUDZyZzAxgjs4mOJ0qPevqW2I38G8ehMdDVgqTDy+F0xHKCvdwkefwlVrZrwHKt8V+pw06pNMjYDoysQZxPs5O2SFmyzzBG+jPAffvl+s/mLYeQ5OBzgc6FF0RtKoqrlZ/uvUTH5F9Rk1z6eI/QD+s9hbKutoCpFIv7U8UPFYygcMojJX3iMCBxdM2tc+ytxT7cp579k2t7mCqI11KUh/afVrrdD0koMYbvb2DM9LJhTpJowz3qmGDAeReop5pt1kMSqex/Z6yMymi27Sxp3dP4T2znFosykSTCaqr9kvuO7E+ciwu+cuwLIVnbQgy003Tk/SquMwyr/puWm1MKqsrB2w4FPfgdNyFIwUam35AS0OBgrF3sGHBz15jOhmXoU4QjPRKrPhbSJBe/yR1OKYi7P1Tb5mFJq4m/44+QPzas3nUpe06ALM+fYF0KRrgxuH8O3yS4nNhgc3uR2Ogt1cjwoAYMAnjjVUap7DPTUf9zYluPipyjBHkaSG6ng4dD+o/Vc6rkGY57wn1HpiblmRmTYKTuMbQcyjsdeebqNQuWLKk4rMwKdYSo29uqrcEC+M8098mtkLDrjLXrzbbHlneLcCJijVWTmluwagp7aS8EIrnFxzopTNn0DAtEIrpswYnATeP+XKgW2hkxrh6XioSuD9fPUzeAXW34WhWfF9NKDOiK2ft0qt3uQaJfHlTdRVBVuyZTjBmkDRrBsoTXXT4xnqceZ6F/flX4tV2kzqO7Z3BOoPwhTSMS/XVOsf/tSa5i3z/B5QG/YolmMncUK+B5xT0QT17ShD0WZBXHVVW/StJCnE5wCon9QA8uRdu9bL9jT2D+2e/3CJRO6fO2tDh9N/84D4k48oPnTXlP94jQs9QlCQSvLriBBJNc0uy0Hf/pRvEw4/TftM2rhZxMAeuh/Er2HduSqLlOG+WDIRl8jmNG5JbE2O18aOhSkdcEIPDD92Xm3qebwQLXHq5N8ekbxBqUG3qG7JV8jG1CjeZopbAtwF4QjCuQv5VonaUME/+S9GCG+EYRu3k+wWWY6f2/uGvRb3DZdBqwl+zCcGoQmhADof1goAncEf9vi70RKyX/wuBY0vSfPeEaxl9CPIWC9glYqYSbXK5SDyilz7jWOVLXyfW7XEBbYWtqX629G8Gs3oxt7fzmr21wK5RJWf407Je/CQj0KnhvpRNTKhZeeq1gh3yxKR+evC/huWJOUnD79Q75+Hy4D96XnD6Zvx31V+JLG1R64R5WgNzgVTa5EZ6QwpX88mb1t/U6cC3fWnGh4WkUIT2zh3AfJiDgTIZxohWqkqt9gOabZ0QVoGTutdKSGy7ssPGbQ6ECxHXDS+EeR8/PLC7jYiglzyAgi5SRH6kEWPUG1BM/lAByFXXqR2CY6jPJDeulgLwc+qF8NsbejH4027OV9HNk7F9lpZAqbTZKmvBV/L0ToN4SSp8pS4mEPvVeYAxAAXg1nMsvzVQ5FBuA5gL1W9vPMFW9xeA1eL2i6NrRTo8W9/SModQb5XzdX8Z+QbMNOl0wWkcCiDu4KFpzwRQGys1Z+Zoa31Y+hhk3XZKLgbTXh5mywKScSBU/NE3KSdGPNFfjvtODBsZQhXo3MMc3L+W4uimZjOYX/TxZMoxMu9Ejw6duIaLVRoy5hfk/4FEFW9wI/ZvkOJrV/fhJOvgm10FO4JuKKACOwqNgRpc46lr5ap6oCTDMnl4KPXq4aDNfX31IjEHP7WQG2PdwGoUTwRgs207UBbr+zmcKVR8XnCGrpzmK19DqIPicRztExQYOtrk5C34we8GGWRQhPjrpCOp+YNsafN1gDCElmTZOtJYTZCaFft9yn/JLRbBn0D8CYI+/xWK3/4ARRXJ5+A9ulGR+MGmvnTvXZmtzLQugg2rmm7CvZqNdO8ZcozmKsF+MidaIQXfH23FTFQDl1ryD+SAkt1YxTTcFeEveh22mx2ENMUqR3v+6olpugx68G01Zi2q20kKHd+00VL4YJ7/LxUcRUl9V5nTNQLuE3s5dKTVngxMkMsCTe3FfhWWzJResWessORgFB7GyR823UnEPXhYiT+jCw81/D8W8EU0pTIvgpaj97vcTXJW+4Vo/+dc9ROOYvJ9gAULcdLfvc3wtzq8CxT4y8Udnf5W41dg48V2dhHOPCZbgCo+Fc2YWvUZ2mSZjcoySOB+2Z0AzqGsFXTKIKZ02ophwCXe/sr5iKy9ACJvZSzJZl5Ib3ypyqcR36knu5i4ChPr9vuTKtRGgIUz3NCsvi6TWER+/00fTyq6QQ+W2/HaS107QGR0VuSGUsLLnXf9cEqqzOXMKzNDPNXPAhZCbVGP2VHct+jRtXW1IVuPQPfCS/InJ0lpmz9+duzrBJkeAXlQxEQhymlRWgQxrLd72eAD4j7lpDLz9vTdfgt/MqxpHx7Qp2TrW+66WiuHfxrhwzqIIDhHOZWRiPcIuCq7mbATk46WUZe20FdSh6ChGcAlicF+hg+SCSy+4rU6sHKGJ3l/MsF1lqYYvNYF4FEIEjbGAh5JBxI8oGo33alOG3v3zTwZ+qKCqsTJHbw3DXmJB63dLTRax7NdLruloBNOwBprrkekw7tpKwmSzKA39nwfuK3tSEDkPgW89iGZk2L8OM3RIWAGZ+nzLqyvP29MeInnL7MpKV5HNIX/RdmIAnBT4EGyEQmxcS3M749nCqS2KaTOVHrpjsKG4xz0uVozLSmzWx8E8UAg+p6O44wbLK5QXWSA2woFC+gq8eFFnZWNlSnHeNpv70a1JGvgFRAPo/KQV6cazgWsyvH82oBOEDEpUoMfO6AUh/nyBkjM3EQ0VvfgxPFgaG8IK3XFJnwdhAICp+BT599u4fVQ9p0j0wljUQ1CBnUQgMNDGud5N7eE/wPxTW+PFH/d/wWG+o+o6HzNOsmbGsw2f/+9IP/3nl//7yxkOyQljBx8SLVjIfyvdc3oW0KwTkI5qamIj4GV1H03kGLXdsoBz/HrdTMyeBOUjr9TwSxkysWpPV0P0iZb90uu74z6UDgv4MPNYYmJLuuLsIdXfvRHs649eJhj+VeYJdSnYI8+eew6cvQlbvpFmE9HM1QCuD78WcefZs/r4v2hoi1jjNb0yDquXVP+BOFMsM/X5TCCfn4CQ1bOilR/xnNpVKfG8TE2b//pR//0cV//0guvA/SzdzXmqIqG1/9j1JZPf8C4Yf5VB8kvHpfB662jQZJwasikA1WpLCICkQx0/ELlW8hYbpYBpUk+7m3RzWxg0iNwx1dlcDuodECuCXv3zUXDty0PU2wRHXPUCUSfnTF4QmhI5/b/R1AwMfvhPnxJAqN6mpaccQRxyiNHZeWrvF9HpjL2AhxeRmtpr4+QRMr62PpuBVgKCoJms2z6FYS8P/gTxiGI1P1H169cYfQrxBJkHwfWjy9jXDMHGNOpnNUpjZLQ8CuledXJleV9VdZu5kr20XDTkecncns1PEt9jKz4r1rdZav2mrsTXPaE3WkGq9z1r1x7VK8Md1F4DhT0gVjmTsWl7KH2qk2cCcu4lF+0hSAPAkRyqSorCAS3CnfHuz1HqXdbgdokWije9Xn6N0kG1/7RPK+so8jFckhf8oiTF2ICWQbfo5sB0oll3pMmSdBY7yRYCc7KPLZXrqCapbl7OhM6g5n38DI/meVZTMHvxhHIl0vFWQ4ReLp5DJXoaBvryHBgPNRANdFYKY3UXrG6Q5mKtaQMFujLrE07xlhlGkMYJ2NFhGF8m+ybTMslafQ3kF7UuY5+JKBF6IPv0wKChyuX1qSLETzRkdE8xft9tidf74k3bBqMXh9f7WFNsDha+jWW785TXs/50DAEPqk4/j3KMcLfp2UF3iD+3sZfL9gsR2fXkz6MgFPyY5JW/cvTHbpxaQwUfkBw64KqWuz5mgEZt65AZbR4naD3RDkMuGAhcOc73i8oJ5oJaecNCthOto28VrL4QbXB1ckTM0UGTiighzkwB19zuLKMzZoWf8hG9kQcHn+G6RxTz4BlTB0DPMEetAZtofHjU4kDjEs6wsxPLPcHmteoHIRrNabOyJZW3aN5XXnnz2cn8fvcmSU8YT9U/3ONjWg74WjEaurl+LraybUORuf9Alf4ojed/wg/h5/6rP4nUq1rdTjOrRXF1qAlN+7t5jeE/zDbfw0tfLZDy/c/R1wb1pLfCrZruxYkMhkhLbge6BPr6lpJ3X+0Bhl61FfvrXihLwrr68PSYNn6qDfuHQav/OULqQ/pVjei2Ye+VegdbWGOnWFfE7XDH/28Hos0SFiQnthNshLoW6bThXB01/k2N7lSwbNM9/Qs7m21/eQMqvreeECuForw0tM2RQ14X/srkP1oSgvpzwWGvFClzec8LcdTMPi98nob4/+n46GnY4rqqHx0ovyxi9PcRwsDeH3JZCpDbcuwAhAJz86yC//Rx9JERNN8JSmjeutBuoM6sGl9wNYK5ekahDlDKcArxxBcp3tXZG4rvWH4mqsMFoNBjve1kBSJ6BLu9Ya9cPAgylJKy4GmmbovLy9aFzIZBCyjOdJ1kysFz0NAMjgn3p/F70lNVe/AEPbIdjayKPnZaYbyE3kBz9ZceVxRBCd26q3BYJjpMVKZrZGB4nDwT4RUJZpmT9P3EbGYyKNTONm4NePWlRulhdygM6Mw5oO9d/YPU+GeoOnEDNedvCZIRSqwHF+X1Tizy5spiBNNQjd5IWRnfRmT320DoLiwto1S2WBZKqKkpo0tAAbfXBdlmQWqyc/UwfvijM+IBNWUSAEOO2OPNgLfWgaUx03gBJ0OteLwLa7gNj7+2soXTcAcCTsk8le6gOGnpd1Ca4r7hgUeMVyqj9+833obkE0B1+a7PiI/RUkpZXRuhbI3Oarssa9jmct5dNL7AOL3vvdJmag3J7KWea0qTKB8xNwHtQRqkBQPhrX5nsInoa4H9PeWal2fvs0ucB/VVSTdA7olE1JaTDAewLX4UEoc0hmd6TEb99LjgvU3QJlNG2w1nC36wf3Xd1N88k4fpucWFeNZ9X0twki7QLtjuyLmUtMSFu27EydLXdkT/0iZAgwOA8UMFbpeO0P9tQfqhvRMsdk8/JtOOIp/vhaOhIx0Xm+k8dQAOH/HOnnn2vN8GIMHbJmjsDQF/wVBm0i9fyMS6X1XAB+XL+c0GKMbungYR1mAzlTExBq8pME+yQ6RNSkud51kczmLoBQCFh6E2809mEvh+a1yhUVGAxPH0JPsQ1+wWO9ULL3w9OBhaevH8joXgGGe6S2ExDS1+hLlBQ/BHzJRULnSAdhE6Hl/835c6wEr5Uqm/Dk0KrKaoySxZ0WXepdiNiD9YzZAL3EiOzDJTK7Wy8bEEiZaK2t0w+CKrt7frSeUJk9APosU790THjIXa61X+EHuVe6OMJNanwHBPMQ/oolJJNMs8Om7QEzFWIEID0NEaQ7ADDWuXcaUq3R1lYZR2qKfv3SkKEzhal3ptapZbgT4G6HtzyfhSBoGu15l+KfsHxqckV3X8GKal6K1GQ7frRStLtNQ9EoYRW6e13Y5Vpp0vCipRK//an3YI/eBoFbYwscqP5BtSIFTT2H9GphjMVYpK5i2ntwJV9YQJ3Hvy1PPLYA0LyVn7VYYnAK00+tMRAnAoJ6NUZz3N/CFlvHLQkGB1rf8xlibn275QFz5BWbn21qpR8I0YqVcNeNY5N1wZxU+LmRMcQBS15yJkeCgFQR+qH1whGyPtutMrRb7YICZYW8saqOlvjq8xLAZGmnNDcgd5x6FujL774YDW31aIQeyTHwsz27UvtNgK6YY/Mu7LFCmZYyQBFgjY5udewjEuhzIPgFUmyrFloMdWuaADBwEl1AlJPp8zm5i6eDM2oYKhlFujw3LFIg3b3VbFFmV7u+uhf62mU1hTnRDFX1rlIUmmcF2ZdRUvMQBqFYtHrWxwZ87PRvZQ6U+2BB++aOjJH9NIiCqmMpHPdb/kkX3J2/TxWfLsRCOtDns1CTDsZh6LFMIRU2gdW0SJ/4YwAiMmCeLS6ASA/yCNleqS/8vDHdhFiuS9ImESKeHVeedfcuIDwP3u7v5mCsvVJ75lJ42D9LE3bnvTxIakr7Y5krTGBeoc3V2sp4qHqDoJCsJf6h4EpJFn8Aa9H2FToUn32l6TN6xZWo+AzVeXcavPU6x7cFVTim+X4pOlf82RnaxU93Qu3REQNSHgpTwkFSt9emBllstgpY5sg3O6zZb2Rte303K3jl69n8a3eyrxhaWF86U409iTNS0UuvnnwhSJ5rWvnlq5DuTy8lcn80tw66UvY9+ZKwDb+v7W151LFOehhkiGJKaQ48GOikSepkP8FsHbv8ikKVC7gtRHo/82PttnyGWpyYWWDkFKMqIEoN99l1etLsbNmEvLccUWFk0x27f4LE+1fuPx+cVt+5H5tCjPdhtmG0YRfEKeHVSN0JVGp/ALm1OJNdeLidgv4aOfEKOkyUNhuJ6clA9rot+FKgTW/KH3/yiZMfOSp2aNuJmwxdzFyDuB/8P2wSWZgYlYGJsc7jRFltSSBvZHnJdUObDdd+JpjqVcslc+7v9vjcEWaihf/pzoPtxL5zRbFxNm+L3pT10NkHTFppXnsx0iL7GrDNtEHU7qWfvRqmBFgMZV5rprww+te4xNJXBVfhw3QAyTCE510zeOFXpzVH/HLwswtwLJ/G9jSXV5OkiVpcQmknRxgH2cN3WT1BXqyqM+luJt4ewKMa3FNwlzyQfopsIfw4GUBJhkRn0tXuTMqNeYbaDW0tQC1ypNzTNbWyR37DjayInvt8hL2rTFnlI6BFuB0mHACOpYNyPcvDlCJvEZDWG8diDbuEAEGzSxM8I/tJaR7HfzWc4PFqGyW6tGPq9pYtYX9YHBv2vQyxzXxOWa8fHnxUi0HoOs40rUuljqa/fdjYn8WnBd89Zgqy1pZ+3krfqzKlXcFlr8T4/sxNWGUVv7zRx3yUfrx96fyt1kZBD0m3Ml6U+ugTAOPjKjuVwMfbDXUNGL7ixnUDfjRGM8RWkC8Rk3Nuw2LNnip4mvSXdKgfqVaEFM4wL+iuYV0HENRgzek7fg0c+KXyMnbzHPSNTxHlNl5a8Qb9eUxH6eMdlAASDDAXMAnefi8wWQzJYuze6FDwVtxu3lt+iP7BpdgdpKeqZJ0KeYA1AeuU8ff5BtNDBTCRGMK4kjErpd8ZZ21hjjSnUiEluX9uuhWdHORYFnLub0NLnmkfNPeU8xPdzUZkRRdW4W9yCQ4k0cT7bE/s4jqouJKQxNbXBZy4fHrSVA5MltMc0+uKDY2OidbcLeLAE6IINghAW8/7GdvOLmPYNdDLLLLL/C6GbjBVxv0ZWPvqZ47RoRJ+j0UoiSmAN/i9vzt3i6sbi+nU/oDTnqC6OXp1i7KOGVQS+6jwvZV/la4bwRyy8xYPKThuMWfgYMBwTf2AwFos0KwJeo9y78zUPdIFp+QbgzQ+Bg1JqC18my3kCiK1pIdOd0870gcx+vxgAsEHQYt3z9v62Kll1mc8aH0ScaN+HJRhlu4IyjgenzOE/xbl8964ZeheGn5+5+v+vlZCMNH9Ub5AViqs1Cx+yc5oIPnwcdM8RVWfFb15dGGdndNobqI/srdlFIDMBnkbosc7LZ+JTf4Pxu/tpKyJ94Gg3R4FQkHGCnsjLgI112Q5kqlulu8o9MDUmWYuDW8GZaPk2pI6I+7/KclUF3AMvHjj+rO9s2es5DbTBjjb0103aRSdwsPh5PASwFzoiCPk4E4zliX3LRW9cEABFkRi88SKleV45OoD30UBOHk/nbqu4Al/RlZuJ+5YUdxx19R/KoqnXC2wNsNNlCXklFUpwXiZ2+MRKlhBsVt/Qyb1lITz3cZp10JFNXn38EgaLhx/65H699iz4JfW0Gbe4LwCLn6WPa8bZaC7X+baIyFexNN4s/dn4s8T6JQ0Et+tjb3w109eGqJ98GyzAHqte0K+qBdPFc/IPA1EbjGkrHzwfvFQAtB9B5yloD9oSKXOYwtT/gVEha5Px+O5sZ908eMNQMK+k6NXCcHxLNmgoWRNARw8aKn4LyNj6RqwjkBrOVUjzT5lv3hZf4T3vHCtZMyIOBRgcKRMgiFtSHuNNNa+X1V72J9gA8roSWROrVKVIzF5mbxj8JDPLzy6KKFqFSj2bjai3Zq4hcMMDsB1dEamCNC1mJ3t860HME8NMRjDmrvhfEmhFIwxDQw6yWiaTrBkZZ24dV50xXfN9N6IAhi+wuz30W5QBpxk9lWbjsacJ4QRCneZwHvXcMfx7FMv8tl5hAWRERb7IR5Y8dFcIYmLPSa3jcA46qR0dT59EbTwdlMiI4bYJ+Bz/mp1hCcJhMWrU7pkYOYDwzeG+pnahfhQgC/AKwH+cGLtWdx4ZR85r3AgdgK2QKJwVXRvdctf2PIdqC5ZfOhuaSbz4wE4j1um+sxNJ4H5rNyimG1CZHDHfuLpl4zWMkNmrwBqiNpnnsolP7MtDRe8pa1EDLCIYFJ4nfb5hDA+OwBWFMi5+EK6yMy/SC8gfvBnFmrg3ALBn/WmB0SOy9363hhBql+tRjnAKRkKZOrH4+X1s0dU5ARKaiGFVvvsNe/cMsxNu6wDOXQlWEWaR47/Ir09gybT3ua6v+fBfRag2zUq3R82SwcvsK8Dob27DeRghPWAyoWORH3c5ZZjzalgKHcFq4ryiNU3QyoPIA9hvx4VD0rejS7b4aD2WQg3/GMoGL8HAMxHkTFBt544Fu3yapGoiN8hh9GzaQNZkEuP/RNAY2ZozxgziIwXGusVmqvD7/tBT8OBUV0e0B5ox5or9LF89PLVjMIV6xTluSrP8aduiUqbrqR+nqhSlFadPOamy8A8IAN+4smvWqp3hgZ3hPYlwCHeo/oadqxd0moJra/MZXzGqCJ4yddsmIfTuwlG0xrn7TstQFf4q0z83E0uaC39Y9vsx8bufO6Pu59LZFpIswoVdLai144HIHiTa1GftkXx/ZtCX5J+VE1iLx/aaNEEpVN/nrBYfBSM0kC6743LZDISLJ+bDP9Z+6EVOcOlCo8zb0DqzJUHnuycGvR+pYjl9TxXmOkDu9n++VOXSEYUZS3DipGijogG2YG531e4NQFHhvG3XNs0CBiMCgFFdz9atfjndYEEK4D43XOs8npWHwIXch/AXJ+ZuB3UoNNkvsyZb1qf+Hr66MO03VrjUNZoAmXRvMdBx75JYPUHw9+L0WfI7ilcEhAyxVPZn7IYNwFFMi1knd37RI52ilFcGhEJrdnjx94/9niBVvnLjf3NDAxnlv/bcerbnqFrtxvt7aoIRCP91yF0qfajuH4O/ZDeK5Wu8A1cAWPc0EKJRpoTlPldshAeITUmy172wOMf5bP83hQmkwagIaPdOhPoFs1HfZyOkOdPguVuayXF32i5vl2um3iXuHMWEJtRgje4+xnBfIj+CeZJvPRiTnIpVP81tA3SP1pyxP6IbDpZCO4Z8aAq2a0muPJ4UKwLKVaBO29iVrdHb1jyVBSI/tjA4/bjQABevUqwl+9onBMVi8E3eSjyRvpJ/hkuKAjebzPlNkWewR6e8+K/42ZVPPXqH+U/yZMbVzJq+qMVk7fFVCBOxOYTbsOT6IG3ff3NB4WwRicGRhac0O+MzXCp/Rb4THL+2/8kHEpITYyRdag0X94P7DQ5xYeDLx0up7H/0X9xeveZ4N9NdtldXRsAOOTN8NvRqq4wfCKoERzuCWa+ABMTGIZmpcuAx1PD2VPw+XAazgNG8CDA9i3NgTXdHofySYfbRFjHCiNMVD/R66iIil+5jasmE5bVI1vbPeJs++olj39BhBn5gIIclvunOxfVSR8pY45VxuRa9E8KO78q0YeABk1TksbqIS4ncbTyExSms5aw7w09MN4JhHdsRbL+QyC8b0FeDF7LheFQS+RwcuIHNMVrDDlewJ3/X5fwy7rEJS+IP93kE0wfA9/JaNS3LwZqGaK5b7g5Pi9+Yeb767ECZfij6fqp+7T/fPRJY5uOtemfjJt5poouXOKBjIj/qz99hsIJRkUAPsbl76oquylnVlksXA89qq6ZzbnGSpALezUzAADw3g566O604aqT3XPROAinxMuHJYXGCryKXASrP8wRyOeWAHFMjVEYzCotkWqjGQphp3aD3sepNEpf47FZPQwGE2bMk28TPcdzu5Paa+6WmvHFFv0Z2xE9G9bsRxgrPy96lE52zNeycbZKlFaj4qIAPoxzarBHDjNPOczjqz0gE//SJk1aVwhFvqu9rjoBBZfFeZBpDA4kTdmhFbnpQyGX7A8vwLpT77oopLQRdKETw/dTxXT0F+ZHMMkssTorSh45Us7Omhsp2RnEsMTJzVpV1NPuKdM+zY/q6PjxhGLyqnPO8DnylLpsnqIrYEUVNwcBDmRfXGA52diG6Lvz8GUHQKdjXB8euN7Xe2dl0z09epMdqtYDf9unw+TkR7lxt303DcdXHhnxlSR7iNn9RgA4fcvzUV7ys3wE+o//dvWGUXI+/VdRd4EYh6BGtEhEqq/mNlSNziDTT91abnfjDsaoqb2pBuwBQAXGyOmcn1EG9MV93D/zJ5DB9aeiIx5xHs+DCymn8ainw5xTy3Mk817exSV4/5cdT+R1w4Wg+RLgIQp9ZOQ6imTnZHcTDM+UNEW50UYh445AKzwMrXiDGZuKMyMzfz4UX+nFWny2meEQe+yK0An1PtMXNBEAu7SPxQsL/7OiNqkWjyBvF9f+zkjeLNKGyt0a7u/xhUSgBKzFGr8B4jeKN56hrm5+UuUI7XHSmgX/AwMVuhZkIysoErfYITEg0JQLMs1jN53zw0menQaJied1C+/D8espT8WwuS5UAAAAAAAAAAAAAAAAA==",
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
