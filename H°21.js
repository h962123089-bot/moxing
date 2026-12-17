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
    // 组大图标（每组一个主要软件大图标：AI=ChatGPT/流媒体=Netflix/游戏=Steam/社交=Telegram/开发=GitHub，主代理地球/静态盾牌/兜底降落伞，无框透明底占满，深浅都清晰，内嵌 data URI）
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
