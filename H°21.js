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
        final: "data:image/webp;base64,UklGRkg7AABXRUJQVlA4WAoAAAAQAAAAPwEAPwEAQUxQSAwHAAAB8Mf+/zo12va9vzJTVwLZUKTuBl3BybrTPfxA1t2FHu5+ANWw7tN138rhrrXDj2MNzQapKzIw3+/380wmUwPSef91TERAYtvIkWRNTeiesLsXv63+ydDjhJyEByy4sfrG694kCfDmdfEPcMEJPtIRjuXYlojMzv3u7361G4D9HV1neDr2A7D7V7/7bu5sEbFsxxrBcSTOym82kEBXfeOGh2dNTJt6Ridt4qyHNzTWd5FAwzdXJny8I7hlfFldO3Dor9suKSxfJnEqqiurzuhUVldInGXlhZds++shoL2ubPzIbLBdkQl3bAP6/3D3+RJOn59z2dZNWzYlg+b4h7f1spz56WE5/+4/9APb7pgg4toj7Axb5MKXjoL/TtmMbCn/+j0vR3sCAOOf8TEAQU/05Xu+Xi7ZM8re8eHoSxeK2M7I2lvwM+Cj66+Waees2n6QBLw45sy/NV4cEji4fdU50+Tq6z8CfrZg5OzYrkjp03Bs/RfHT56z7u3Ea31jSCoY4yde+va6OZPHf3H9MXi6dITcJiRSvCVGV2O+m3ZT876Et2hIUpiEb8Z9zTelufmNXcS2FIuEhr3VlsUvQu8PF9uZ924HYj5JDj8GbL830178w154cbHY9nD/r3RdJ92PLwlXPPhf8IwhCWKMB/99sCK85PFuOq8b1v+hLFeqdsL7l8vMG6JgfJImvoHoDTPl8vdhZ5W41nCVyKcN1E3KeHAnxAxJFRODnQ9mTKoD82kRa5hOy9hm2FEauqQJAkPSxQTQdEmodAdmW8ZwnGU5kvse0a/npj2xFy8gKRN47H0iLffrUd7LFcca+v31/fTXyKd+BgFJmwB+9imp6ad//VDvOmGph+eKpBY8QxLHeFArRc9BvYSHcscWWQOR0XlPgE+Sx4cn8kZHYI2IPWRxZeFqeHZMfhu+IeljfNryxzwLqxeKO2T3OL+HptszzmtnEBUwSPt5Gbc30XO+OENUxVFa8yXiYVACBi8i+a1Ei4dkcdyZPbTmjd2ICVADgWHj2LxWema6zlBs19KUH6+YQRGYWHzJb2Lt6W+skKzhvRVjI3goA4/I2BXvsUZC1unuN8AdslEfBR4b5Q5oOM1d19oAz6XHe1EI8c7052CDdTrPs+UsiIwuwjcaifEpGh2Bs8Q+9Qpl/8dERq1o8gJUQuA1rRgVMf/JDp3y4soOokXL21FKQUD78qIoO8Q95fpsz4EaiTCIWhgkIjUHej57iosjlfA9WTXgoxj8gVXyPag8pZtb4QnvBX/J/SSB0UxMwCdz/xK8NyFsnUpbDZRN/Q2q2YLPb6aWQc0pNNmypC1aF34aD+Xg8XS4Ltq25OSPCoXepmXixd1eoJ0EXvfFE1t4OxQ62TXO8oGOy9I/Rj0FAR+nX9YxsNxxTna8icfloYEYCiI28JA8zqaTHDpSMDCwZMY/CTSUgH/OWDIwUHDiJ7jhV1jj3qajgoDb3DW8EnZP1GYtYs+ilX0xo6OYWN/KRXtYZJ2gyZUtPCpfxkNJeHxZHmWLuCfoLzp2MC/zfwRaSsD/MvMOHis6rtuyR7/Go+4DeioIeMB9lNdG21ZCLCvwvpj2L+PrKb75V9oXvcCyEuLKjV7TuNtQVIHPbeOavBsTui0n8+/cMLnFBJpKYFom38DfMx1LxJFz6Ll67l50FfbOvbqHc8QRsZ26YLM04qEqPBplc1Dn2CKW7AvKpr2Fr6v4vDWtLNgnljjWJ44yswCDsjAUzOToJywnLN/j99m1QaCtBEFt9u/5noTdUAO18h6+tuLzntTSEHJlNl3nl3cE+joIOsrP72K2yBR2yPfxUBce35cdTBH5Ln8N32M0FnNP+K98V+xdXJz+Mr6+4vNy+sXssuWnpmAhGH3FwMIC81PJa+P87F6dpTf7fNry7qRz+WWDRmMxg5ct7+TOGlMvv9bYleDxa6k3NTfSaG3SWjZZjdz4CdbLFq1li6znE2/yqOhtJY/yJntmV/T5RmMxfl/F7D34nROuxUdl+Fw7odOnK63SaC2mMq0LuqZW6W1VNTXlf1L+J+V/Uv4n5X9S/iflf1L+J+V/Uv4n5X9S/iflf1L+5//PRX3jllXguHn1N25j/Y0bWn/j1tbfuMn1N253/Y0bX3/eAtTnzUCB3hbU5w1Cgd4q9OdNQ3/ePvTnjUR/3lLU581Ff95m9OcNR3/eetTnTUh/3o70541Jfd6i1OfNSn/ettTnDUx/3srU501Nf97e1OeNTn/e8tTnzU9/3gbV5w1Rfd4a1edNUn/eLtXnjVN93kLV581Uf95WtecNVn/eatXnTVd93n7V541Yfd6S1efNWXvepvXnDVt73rrV501cfd7OteeNXX3e4rXnzV593va1N28A2pu3Au3Nm4L25u1BefNGoet5y1DfvHkIVlA4IBY0AACQvACdASpAAUABPmEqkkakIiyhppRcMZAMCWZuxtDUkoyvfjf5F8DduLr6Qed4/xf7Jf2r9wfnlr79L/tf9z/xP9j/af5K/qh6J9c+aJ5L+l/7X+2f5r9kfnR/mv9V7HP03/zvcE/jH8t/1P9s/xX7TdxjzCfsJ+w/vJf7X/i/6b3Wf37/WftV8AP9X/0P/09cv2Ff3F///uCf0n/P+r1/yv3K/7Xygf1f/e/tv/0vkb/Zj/5+wB/+PUA//fDHeBf+Q/z35Zf0jyLfcv4/8nfyc4Sr/U9F/5B91P0n+L/c74vfz3/I8K+AL+Kfzf/I/239wvQz2fgAPzj+jf7n7ovhm+i83/tJ/1PcA/of9a/4HlLeDD+F/3XsB/zX+zf+H/T+7Z/ef+H/Tfmj7d/0P/S/+n/Y/AT/Lf6r/xP8N+Sfzk///3gfuz7IX7E/f+1kffCfqd8pHd5/7vo6ZwvHM1Opg0r2fczCeZWc1+q/a2kpAWT02NwKuGDipAmgok2VtXte8rjoN7Go7QbIo3ozeIaiUe5rby6HgiOtQdZQM8/z9eaVxzehavXOuCFqTTE37Er/y7GqGRncY2EmfLWny8W+nAXdh1nHSjcpSppO7q5xSTeK1IS0NACXMbhv74QURrUQ6ymEU+zFIz38j+Y4h25ZHyxkzOFg/K7+MQt0EPAlAtHMJfsBb987DRvBpjT0A2wgRA1Xrf92fEN3jaMESAFttGW+gxYHS1e5VTOC8/OPQYk/2/oru1MFnBujDOu90Ro9tBPQB7PWfa3mIKaoVqjZ8EB38oHGVgSaqQ2g8UqnMcgGk6PQ2WqMhSTQMxYMQt0xhR6SA78DPuxOz9O/FBQ9IjPXicY29XItDcubyJYVQM6i9SpHdOchxDwTw/50wffz+h6LmB+04f5kUQgB50sjdW0SqI8+Xd0Lt8aO4AGAKaKbbyasiKh9YyPR4Up7x153vnjrbAqit7JzmRb9HnTZZ32ht49ssZjr1JZHx//gzYo/Aa58Jsu84ZkUjbm/46SeQVwF5eChhabrAtZ9OxUSu5nEBO83BgIgXIUli1eCrQmsK77OXgK2hd5wRLz4XzJwQQxseL//cebo4uliBueSwUsz87yeaLQFN6rKRvdhSuLWXIxWPqp3thVZspxVHUO1+E0eHNa/lHLrJezPiXMxL3vO8Q0FjhkqEDMXMus+w5xKg/eBg7GeFZ0GjLb/F4bD/tpokUmROeGmO98CSjjPRQ9GqanlrfxBwM6s48rlWw7xxLSauyj7FacasbogOKmI0E9qsSs/n8qdfDsmnOVfOOaPh5EyJd91YOC6rWpONb0gqHRAxjgGWOZEksD2zFJ/HFuZDwYiUEk9RjpR+r7PWm2myNhOMfJv+WtF8d5UxGNrk9sa2nbeLKFC4zRA/HPWXc7Qm94GbU2VOBBtGyR7/UcdJEUC4wREH2pOHu56CdggnJcrW1pcOQ+nm5XVraQbi1udBuO/uFW9ZG1/rBg1K78+ba7Rm/+k274jW2t7eqS6nGuiae3g/al40ilm3JqRUJDeDBFPT+OiNfesSA1ufUKdHra1dInkMNDCLlSx9BvMDxLzB4xKED/YLK3uRaR5fnmMjNtpOJrdS8+inTr82HmPhJJbCvmMySXmgYvtE6vNofmIq994XcUWCGAPVVRuhChLqQ/nd0CNlXmCuiXMBO40KKRMNxQXKYQg1xLZWr0N26iXAcSWtWnbG4dbiiJT9BSKLL/po60UqPiAhzRGfUaVYhMEpfVYX30aD113jNoyPm17ZBPXAVJp18BiTdiDBcFbOIWCPpfLTHO9lPqapWDOJ8cr2yoQmQlRV45d4L2e76bnxmPka3Z2xX8YrFhSPkHnXrJIuX2DKuUhRRHI9WJNAcuGbEupYHWojfR78Vj9p/py+CoRRtd6gdlUDvv8gLrevS4mUKVhEyDCZqtZr1utWZ5CKFajYlTij68qypSYrDSgd0Q8g7GwK2dSFcNK7sgsJ9Hzs6L5hFsXzOhR0hxrS+z38LDUf/uSwAD+6vuf9PBR/YZjZL97kLZuceviS51hbak4UNpCSvMcT04WLyi2nUAjpWrCgqEnEq+DBCt4qKROHepqiKM4BNkxdijk/VUhj4R+mq97OSigifGOEuTOG78P2eV85DPVGaqexsTLxfkZt/JnYokWab9Uac6/uhSGlhqcpAPfNWCbbdTfrvKqrsUIGvjzBTDEz2WLbQ+TMkHdbJvVR+3JWHyCxByRpeMY1fwV1hnsjNOvWKoWcvUpehvgdPeXFI8KuIow95MxBRbXmaowbaVK2uBO94ybB+QZT7ByTDtdfWBqRShaSF5UKQprJ93BOvCH3M2jhvL+UCANBBx2ztmOS1cRRswuGaboxnVGZwoDxXsghjcfdsMQLYjzZDXLyLcIJVGVGhPPqg1aXksrr1QuuHIY4B9hmtFrrQgNR5MjiZMbuJa17AKOi66Sy29IN/2V0kQv1cfjcrxRH1iiVROsCs4g8+8/7FiZziFeG4jn5ttcjhSD3oVGaY62wCm7m46pMbyYX7wDf+1EizGq0R9w/1PDRdG7mzBzf06IcX/yucvVqko+Y4OR/9HuU/JyazOaIqdVyrYDgdrb4V+7GJnsPq8/m7cEPEDMjGNmy6PuHv2SdPopPFaPZayKWgEuxDXzuSYJqTRAth6tNYpjNLi5gJKMBbugkyrw/bb2tte/uFUhp06eMXA7jXmR26J6flrHY3GY9p7ZBZSA/TFGFdwY7WdjFg4s+O4OiAPeZ4UHzqk1Irog05mlaL2AFqjetiMSfwFZSvTQeqwTrz9YUR87N0kgh+XZUgKRkhkzqMDGcxPvDxUEOY/8tRCZg9xDnImom3GwfW/ItFjDf8+D7mI7+HAUgqQIhuKifPtGG1+SMOBc27+QhekLlrWEF/kbyMgnt87dHEM2EBZy1WUQKvju65CefnZEP4p+aS9N3cr8/j4n/HH3kna3TC2sOtyHb000ETOoABn+6nzY3/ky5WMzHhbUHDKuqdW0XaerufmTl2MVlyrVLGu/mDwetp/EyQlPmDAaDmTI2i9jlFqNlGfRI8EEBlUh4SCJkZXv4U1zQ6A7RVDQCCCmPhaJH3m50EHZJyfcySLgpZBwqfJz5W8u3+RfpTQB1iEqkl5CWHBuN2fAP9MvxNaVG+15niGoMkOQj3xsmfKvrg3cr5fAL1HeX6NuBq7hQkuwHVUMuOUvraBC4Nu9Exh8PeUFnqBMMyl552T5QkgBi7JsH0Igfe0Vtaaoy1XIs6iqTTjBLA4e/ih+WcTDXFu5C1Bw88BR6SXX1ipRHzlpKIWI3N2UT55/3hNxEuS2icad7thAPycCDoc97P4bnWpWb4Nyj0cW2LV6rtQzHLHFKsqzCqUr2ixVbIoHCNvR8/xpD/BVGV/wtkGZfGbh+xZmODQsDD+2sK4rDHLvri1ctZUz06eT/G7/g3TnCpt0vdN92i/exRdll5w3an2FvQ3+gVtXrXxHWW7KFkutY7zjGFqcL+Lq6fkppyyuiHDpfQdUR1RjMGMPeJA3AcMc+/ScUHpciXLjo1O189BSwlWEUdVMlPLuIZCGSNdXxOgIXzauZX1ne9vJIQbo/hPP2SNfTo4aifjE5Qs7LIkj9h01a6ztxgs1ITqsRXrs6x+OG69Vuld2h9aTiXFp2nCnP+gSacpgZ2iky7IbFqChAiOYGrfrfdzOYr9J6KkhM/fswdUxadkDV6wgbcl80hy2krv4eRNEyxrFeQ+nHkXM/pzPT1U4Wf62UMagKzYLSCPPQPJUAucltEsaykoxQxNUJ9dyMQOcH0dTMr6hC4ngiPRsEBrJmHgHwFBhGu78jqLKv/wa5MWENcp3HT9lTmlLC+8hCEe75O5lB0TdAR+FL/dRvgGRbzUCYnl34rjk5Z4b7cQxm0ud7MrMBKScIEcBjdLy++Pf0XspsaypX3+MblxZHNKTOqwWJYcbnPTYLT1BkfaRQ6nPjwENJPu5pu9gC8OshCqKnl5yPbC86vu6MNOf7UhLwzhvQvJFIZhtcbwKZWppR7lBhkg8qiu8MU7NRkCPWZnBWg6IWRpJr0ojHXUuCWLuSYcO198xb8Z7GJccjTIwAC+aW20eFzlgB0j6tC9WGHN1FARSRs5W78zycfCgLj/nc5cElz5P6zFACOGllywMYT85ogGsJ9mL04DRGj+R2BoIG3RzViy9lnljGE/Upap1naMTDnf3qqWYTubG/VavJ1k8T5zQ7foNIWK/8Wf47RC2yKvlDzLqAUEBVxKIUgmD9QYc2i1KoNQOlkSFga2T+Pw8qFsqh5wiAtHpLQuoRDZDlHQ+ZfTt9373x71rhT6un0xHEoIF3ewuGKGSs+vG31DCul78tZQe2Gh6nzTamwgMChSRUsWO0IlBzDJZqaxfcOv2L5AGxl7Pl+j6EblwOP9C7PQ89CQGnhdnCPxzAufVRfnROPWZKQU4taqe4DrG1yMcd/JRHSszCLL3qB6T8sr8jZlLBcKH33jwj5ryu42CEagTzy324BYEOyEdwurS4ZOOpIcZnzKot5aBe5EjNOV5QNOt6LO1Kf05O7UUSnX/8SEThyWlDGEsRQyjRccsPmEU1Z4bqRBnOV1Vq8VtYqBe3FRu37Kd7dZ6X9CptMLNZ++Fc+TeorIvJyN1T0ahQz4zYykmLjyU69HLW0d6j/cL6htR3qI6PIEGZhDKsZcO0vVDfHGMuMfN0kCSsumQ9En9wjSakp7bklJmSbKsh3neNy9tkdFnHgLHkfB6vs4jTcKK9Ggezm6dEt5oL5J4zXziheMRxRwYxwqsqTmTOs2YSfC0tsjKaHv9WQbOsu+1xQpn4APYApTQ/f01D1Opf+jIVKVO4VDz/5vkrJdE8LpOkkMYARDaWC4KIEKYX3fOFRxyjW4mYAOhHrP+1hTb9XFYkHDKHIaV9lWVfiVgCQVSw5AlYlmDtyBNR0oI2QkYn/GXXGpzdlQOwnoxEZyi0h9czte4PRN5YRYODjQb2t7iw3e5rNII7yoXHVD1r4RinmAymDYPHkRfkjP3eZn+KBlOQrF/8C+RoFfBndLBGCIr+5tZV4rfkRJ9N4WfVZJElHxvKNyB7DS017xdKPLmmSrB0HLCIz2XP63jOdCgQjf4Z4d9dyJFNFQ/WuOzH+e6DFbhHRHGD5t5k+9EQ+s+ZIGtLpSFePEtIQIhV6XuFCLb/MeijI8IFbh/jpqr7/A6QgudbeqpMZWP6xnW08QRDjCE1lAApqoLhWtcTunlEvsfmg2CWU7/t6JgS5OcCZuEqbl/VTZmu1qfCnEgIOdoSLTLhm3iKmyNKHC69RtJrybf/HqEUOXxGL5aLIoEsT+TMoj4lj5LW1XSNZ4c2UJmf20W1NDmr4GkypEquRILdv6G4oqhhEj9+f7jdYe+MhwfhgcbSAOjsjnTE9STG5RsA0AeFJ2DZEaSoT8YJjEXvpkI5eh35ndb3v+t85kg8/k7WVdhwmFT0Hy0n5bk4RPnMch7pPb+zlxPe/Wvp6NI6r2p9Lu0r4TJya1qi9aA0cHcdneIji1YQg5CfrBp0JUbnChKGr4NZWr5el5eKSmWCbKBD0vPVXzm/aKxhYLpfbqAqsVDXvesYqS03TM8t76SfA+20m0UVCGyNSZ+nS+hnWkZrtK3aN51haAZkFkYKfQ0pUyroBTk7iY8xST8YKunLCS1UfdzmrdyOj+E6GsGz3gY85XpYCV3x887UXjJU5eqZHjUM0Ar+E9ShMnvU3K4V5xVBa8E0g8PO1cJPQ3hKYm24Oa/Leav3mOivHhfib1IqigAdKML9OIGbPdPCWxTeJrT8mqoeDt+/j6BIBkpL4DMUHjsu2qVY7l7e8cv+KKfDJCb7ZDDOTAJh4UYX8OoXQBh5uWlBLmJxE/HA0oMmB6whk1tqMcktLjK/VqrHTwl7Kn5kaT4NMb5yciHVVXSTz+29NuXmO0W5zInvrtYZBb0Ulbxci4EWYkdHMvoDwBBDj0jKg8Pmc+rSoWX2aKvrzHxgyA12NTnD1luRYHkmtfdGpv+2jTgfj2YcLReqyYEdymj+tGPpxSwCEoJXsEdWznG9WiOTPvc8uaU03s9Pzga5dXR7wv7DS+eZoX5cb1VPcGE96e0CvHLwz1ZwmEBTmMZrTrI9TZRYnj9KC77jaLNIi2V4ug74hssXcCtPSzD2aKfyF4Ny19Y9icoa9tDctkBVb1fRNZaBost8QkzSPP+xObSYFs8LX10ihHajJjzLpjLCqXQaVcI7zlfRTSre6XbaCHyBgYVQT1gfGCamVz39B6lJJXTIWq1s/goT7fV2rtvQoAoQ5UfpsWP9yUSCDNQiBkgLLCW7ZG5P2/YqoVefT+I8L+0mTeNOYOAfmt8O86EXjkzetS0XQQYM2aNFVISURs+LScFTWZQpa7warOke5xhnSl+sAM+AAInAKGqP+kIsVllCpi72ASeUbl7funqpfFyI+ql2sWpgKayrykI4Hz7QvkjlIAsndUrAv/waHZ72KShJpK1PejoYVEG+kUUmaPq1ez5bWFc21qHlZRc8z7POx4Cv0/xlFYMgLAPzvfKkmTPSvbR7BEBpQkCi6uK0ipKaCgpbUnDIzFQSQ3s30vGYOMJde6Di6U4G/Qgq9mEWbjJPDgtJy8EaxrvZ2LUMhg6iD+lGbVPmqD4OBilB1mm91C4/BReSPmjTGV8fUiDA0IFmdiQpMiof1l5iH7o4/GUk5CNoGSco6BCJNU4z2klEp8cNAY5WZnLbkN+WjoyVPAMc6KQuvEuVQlYjb6VpYQad04HgL1SEfGGnpKgA3RWF9OB8krXfmu+2Xh//AUbsyzERTmkAWyoTaJsi1mQ/1d3Vvs5ww3U4O2a6EgcNvsqQulBRXyPbl1S5uarhJ/AOty5TAhcBpAHu7uEFlarGU1rz4IGNb8ULyRDyf0YeNxfsnE2pvEva16eQHqhIVAX8oF5E2LYUXsy2NJX8gpB2a/uOOq/gsMTKb+eymWgNalKQfC+WbSkBxtZzbRhSLymqVFKn8gXofal3oGk9laClahzqgyO/2JbKYIEZIQJ02p3oLGITD3KDbdzuBApAd/KufJgN8WNWvpHHokfgnGwM4JBAjtWO4hL/5ER+x1SwN3ffU17g3PsrlWsO2muNEFqIFiiKFq3+ln/5UJzPL1lvlMxk30ds8ZO+LVM3z/8agLTownCBCE5foqNS2F/8M+g3XN+GEBRkaq3CIAVKBNSakUQ4crg4s86IPtYaVUJIMCu4q6D7QUkOX3IVjAyGMlSYLFWR/SFE1IwcmcODbcqCRWusBRrg7p1NSA8JXTg+B3RrzemOA4Ni+64Xi7LQHZIceNUW4Xwgvx7JWxSYqBcw5zyvH+cFg8G/ZTkeCMJ+TzDcsghybb8vXN5SjUbWzW6PtHAS2c7qiUYVo3Nwrz+YNY2w7Z4WpE/ieTfTZ4oxsaPUxquPGyp5LhdyX2Le6iUYjGLSV8suJqPsRMMJRqJZPmMBwi/c8Hn3nOyzDhi1Bwe/H14Ul4Z3xcMweWCPvpSMKVFoR2SOO21riWfMorPSlbqnxvNncXDCKPIjLmVPDMTfana20QqKFHoxGnIHxyP7uc9qhfDVjCbwx3svjKbNIci5Muh8VSovIkoA813LBMlwO32PCwcHWeYi8GZL7qfSquU/Uh0zcW9NL9p6+KJGkiJgxFfWteToR4kZkQojxUIxH21GnWousHdV1S5QZroe7eLzPoDSvtnb+OPciOu8/HtVQRNYzQvZI1Ip6IDKuTmhYMSC6DllkVWChR5uXRX8q95G0h9XOP/cmc9UmwjRW9BrfNGuZKnCr/Ll0OMBD8BZcdHraVPp4S83eQvm00c4P2olIpvSpmfU2Et5l+PJWKVBg43htuAk6Oo+zyAZVJ7enAFPUqSGwKa0vC5jgm3F1qVGoU/TsN+iNyFkFUFL/uLP5SeslN3kuoCSPSlBLqM5fNbcFxKH+Fv8Y4p4wn90KfJArRJbsYPaIani0Gfwzyp739FvK/EWxXiLw5p+cFcGzxKQIJ6m2hJnCcH1GS8q19Jct0a4wj31a5vf8wuJBtvdqMHUveElXbiQQ4U1v4fZViVYizsrQAEWVY2CDvlwtWpEIaTiBGqpvHa6wjPnyryI3ff6vnaVlGt8SsV3JDA+gekNbSJJdPe21VCMVn+T6BudWFu8FGaciRu+S2pVR8y30z/4xPlymEn6HV+0QDt2GwqG42t6bMx5WuKkOpT8g/4oArxLKRbUhcT1hNPE11logVnYQfsiVyNXjr+gG9QKXnoFQrud3ybAiyEf42DzXZ5uux3lLEv8WCLD5UKS2XzuaPUBvCSOA5LDr502R8uesdj55SuOXIINfcuee9aEMWC/ZRVYMi8At2IoGeBSyTAvy4oUDEIsQmt7bUO8D8Gkfom4YwJP85chPDZZnMutTeFmIOqHAxx2r5kvvhiDOhdmyy7Q2Z3cpmN5/XMynl49S+41AbtmTeH8QsH7zIy8fCFlnbUEH6fdwXs0Stu6I/uZiCNfjVLeDZH5pQyQafMDvdI24baF55AX5Gsm2P1UlEQYg+nsFTJ7Mmr8W22kzLfjzRX5Sis4y7jYVTXUXL0ZhA7Ly5LglmFKxDZhy0hrOB59y/CA7ptaf+wb+Q4oGmBPNNpABYOEGFKsEdR0mCdmBd9rmW6nCQoqno/dx5aJOeIj+B9LYGZQVI5RmOQUXYJtC5DuE1k9GE0qatTviu+CCWlmG7cxlpvgQX3/unWjfhq04Q7Jel+z2J2o3hddFW/bdWTKjhY+sQoyhKhBGPsL/h+bTqVQdXStFP/ztxjbJTFsrIUVyNGiib1rEmKSzfFFZNCNmujy/wP7/Im/jivdlbUwZ72NyeoJ+L9upkArRks/qnwVyIv7NU9BhHvXNEXlMCN0wNS7PfX6KHUmrrbD0impWipTMSWtvg5W2IUYjPWAUJvCufAlpgggkWtHTDDDcBrAoPPPPUwMUJZGGtlFwoMHu52yl4S7zs+0bKKsJvkVz7tb+hn4I9P86YL0ZX53VbNXiR9ImN6gTHlr9o7iwUYIcP+mB/aDTpKTyDdimuW3HPeUGwuVYjHlNH4qlSqvzqUUAPHFWAFBuIUIHsSxfmVCS/7GBHNS+lBlLyCYjXoqkqDBKTDL5/0qIFOHovXPDSqEm5OpzeMjkQa5w2zqFWun1YNcaarSDbZEY2jlWGGemor70aoXgHX3AVOryJk4C+V29VBxGuodUQDVE77c4nw75m3bx2clguMTxf+TbRiFgii+NlaMqIBHT3lRgbWE+hFZvdcdFqQThkjKqI26+GfATGrHmeHOq5ZwWjPsnvZpOAVkG5mlI5O5UrohS1yBYRn++WxrP5rtOouvi7fnmh1JSGeXdSJzGJP15Y7NMx8T6tO5wBnBM2dwdcaxxAn5O+lytqEnZtplfROpQYr7U4clyPwHGNXWKh4tRgN6kv3F3lUYH9K2med2OrVCD4joWx3t29nca8xIeMhgKciYVWDL4aNLVHJCa307zoeuDiJUjaHngu5k67OK5SzPPADT8hXubXUQvEyB4gAW007zNN5gHUoemqLZx0a9psFqvVzOQNo9gdPVYQVVPtjy3N0xjFjfKbJPRnQZsRijHuueqFJQhPtOYhP6sIknLTRGYecU6MpKX2T3Ih+onZEabkYuC7WvVpNOkFyBHsubOFom5/j3C44r3k+LWo89pB6CnNMKP1Yf9C/bldUavz3GI1IDAVfPYhYzXTJTGblbBUQmp/DnFQtWHb3B9xqhwHD4RwLaJL71AUGCPzwEqmxgrf9Vx6No1/HjMLCRLpGqTbI4AIvCRJtkTSWClorGpYyDwQyJcj2trvr9EHfOEN+WZWBb7S69x3OJc6C6Vw8h6p7e1B6yKyHMuYthqQgVCxxXQgSew0zLsz/b3o8tDiTWfkQv7LV33/zilzLtc933CzQ4QuVZFKAtu+BG0KXTHkg+CByhTDW5xCTZuKnhmOmpcMLLd2PAOGq2JSisEtQ1ppIzk5nqlpLqCO/WMK95xIR7uMsnPwmqCw/YTLcJdCturdFfqhvCdXrOkWkvMIpuHLeNWn38fyP9dnqS4V2Rci3cdmHiCJoP07Hpkl3Ufxdl/5mf1jOors9eR8rw08RyUiGeYUvfunuFpp23LHBtjd4J98ynYYYYMZcb/83g3y2P6tQ7/W+65DB5LcyZbZfS9dEJiKUNpKCiYT8q0GB0tJJ91js+Tgl01shcC8Q5YsTRzggCjtpBGXhKBdKql/FDeBv/ebI2UVlLMF1LPIa5P9CcP+OXIcGoa8HpEycMccd1whvoeaGjgpBc5MPjH7aFq6EgzwJ4gQPYc8IndYd2u2pdQbzbsypve0Dsx4AilP54AukXNNp7K3++NLLHf3mLtBJKkIF2s+78qxhVXa4yDyYkzyViK0zQPNdaYXJAwda3jPU6BunUz7V+XuuGWY2XAoHXEwiNxJ+P221l6/yJ1lI3mKwfUXeUmEFMH1Tn1OrYchyuGy8XvZQ6amK7GjDFMo07RY05ji4tuTMyzcGGrGPCqjNFkBhF2/X2YTFUoAAZqgZpNrlKrEjdF9cBufYcPbIe3YOtKUJRDVuz77m9a77TRFoqkhEb8mVtpLaMbY96kI87ZRwqnwihwcLJ8sPiNAX5YPlJPD/a3do53TWp9nd0H17ZTsymo2mFbX+G5xiD+CBB0CY1HiQfR8Oiz+TvRV2uxhJIws+AO9YquA24sDNzDt0Vp2fh4CBhpTz5qnYnqLqenyE6MAWWOhFTMag0O1jNfeY3JhDvVT1IzlhrQMoMsFuQzl2cMAaFSrYxuoppVQ8srrxycEY2B40Jj0y13GERZVfDkoJahlo3vYfCxirTZNtfbtwgr62EjM7YOIi/euXunDB+gQTraSPV9nGxPQJ3zaEC87qQNAJkUg76fyDERQbqcurOoGGF7WCS+oYJGY7MpDLv/Ub3XAqIwm7SYl0PAiK4plzkFYo/fLnY78wRumdQtTO99Wnt9BlBkSTD3aTN12/liD78a4V/PR+6uaL7eYGD0bKVPd66/8cmhtPGACPq8glw+bePWvSEXlBHYtcSzrTE8L8IcnPEsf0MUzF0hmPTFZgOD6l85W+hGbGv6QQwytX7AJFfaNf5wV9EVsUp94YdW1lS2lpwT+i30mV0aj6rMPtBValUGFH3pTNC264IuJbkoBEyrCzulFyQPBguBbHaUDLbW5iGN2wu7Gtbq/NesJ5poykVnFr1htApvQSnd8hpKbV6WFI9oHiul5sijUikeDRJef1tBBUnGXjMEAx9LYGMwUQAyDGpQGZRESp9RXcW6Q3EIO5W7/7zvRaqb2MGllrwnQvYhwxu1B9qPmoeZxEITKxNIQ3qaE2RYULS9KpyhvVtLT9+223dnM3cV3aa08CBR9f8sJZDktWVRsfziYhOEDoN8AAXQa00FINjMl3fusW2NIGqfqD8n2NXFS+1sIxC/DidCqxauM2r6QbSjsR0NJX4PJY3Fn7/MgABZqsN51MtpSeZBrwdeg9egHbxnoi7QjWAHFvg+9RPAREoBHVr0wqsATnx8cWzJ91IzhLj4sBFP/7BXBHwwwArvJUS0wA6BB+PuLbWwYExNINaYOfL4Fd6ON421BOrOsPnwHRXBXbBP1p6/OFxEWxswoS+gkbMhmexWGQzVSkbP01ka9GZ2hgEvPJqqHFvTJtug2RVpRh5c8nin2yt+4pWdeJPIN2jqhFYWYGB7LuPvAdAHTEqKdLxLn4d+pkg2XnfrtMcYz3pAGiXn0udF8MViHRoonGC4fFj9459ZQonoG5O6HODykmxe2QHzOZWtSTbfh2E+hs0I1OftpNcXdPBvNnYfXX79Dxebl/WPFGQ/Nun+/Mg93ofks3ZSOysBjo5MgILw1q4F1MkLyz4I29vLaio1QqB2oFtGYRtxivRMx+gxX/4N7a1PJQg2+xR48epm2vhdp9T5M0zsJUEWuFFjVeaAr0bZ0fDe97hexMZUhiWjJltT12Wlmumc8ZQbde/bAfjZt5qcTLeFqDXiY0ZEiAXlgxqnSx/s/zzaWnayYilxFW1u0Qx/7F18l4gqf29taX70llwVRNB94ypsjDDa9LTy9D45CUg6y2KU0ciijh3P2KNvwTqK4YGscJtRnGsdo1DfNUIRXHiu356vbZYgpo/PeTHATAcad0/C+q2CkLu+zLy2YgyHQ5tdS5dsFj5ooJokOwRbFDXBfiu3LX0Zck92Mm+S4WSoZNjKkx1ymouPJFmrdiCMVsIbYJgyxwR+TriHJXngXfD44vwQV8GlxEoLzShbHxtR7i/Tdb4BB+jv4CDJVNxx3l/7EsSalh8MmdQcfAOpm7q7wfb1IGLXmT0RFm6gQ4BeQoBjiPCOCtvifdBWHDYGSVv6SuSU222sE4fP0NpibvI4L4SJXtF+ofZ6J4/0PFwh8cRJOuhQDLtmFZTKZqPqs2e63FRPPc0Mz2/D29BqyX4CLqXtbwYIsQrR64TffxiygGFC6iXoH66qZe6D47oQwjmCtCZbbXEVg0jg1sDTUTA0lj1OdEcE4amVLyuhl1DgQ6/IDZ/8kyn/6nLkeRX4Bb2tm6j4NhdSFwmhG59exff+TB615rtibTr9HKs9GFoBIaE5Y6Sz96VdbYKfaVBnO+Zos73ZXmtH5BG/AmYbidHNCqelR2va4Pg0faziStlhQEw2hxVZxzIYfjGfNr1JhgSBn8Tn01MR9+F5wXHafN1IhRQuAdRJ7U0jziuSDKN0i5VBg3QP6CY+Zr0Ob+R05Cti167ouHI4LobsKLCMsdOqo8pwiuYCZgWVUgJ3U3af6ymnk1+w5eWWMgXQo43TRq4WEbMkYaR17QugAkcqWUQ//0M3XupYN3/Xn+6tL67WJiRhb3HOk/r9zeJe99gjCNXKyfSyg/th+36NTKplBsI4flbw9Z+E7iV5etIRVL1CWR2gr/XbfsY+cfwm9mbC/RzF5iqSpbU06yOCGI3rIqd81KsHOB4FfDmfcOwcICnffGbNOkCkoq/Vr7MzCBL01d0ZP4LTq+KcSkSTtqn8y98tdztduBXV4ZH+WF6bPUz9LY87hqrBhtrl+WhGZmWHc8sF/WR/zqmHonV4MHTkahPEDyZ6A81/FKRkJeK8C3fskcy8UZVGSXK4eIrDuwqvnOUX7AyeB5lchuoSA6e7zSJbKZCW7GiwGuivtT0FYT0praSxftOX+ZHaGrXszK2WWsCVJ02HFIVP0PiSNAJFKt/IIYVIs7a2MUBrCqhrt2CRTuauFIsWpMF6xIy5oCpWsOV+3TwRGCLvmsoeK+U9TBA1lzNdJi/39wen3cygmxGEliIfpYEpyo6nJZSIh8GRLKo+ALWfXVDJbdub9+kWGqnkXlvaoFXqDv5np+91L6m4MagYG2TCwVJfnHI8jnaVudVF4CwgqN0pgEwJmNzTkLgf4KdyTDH8Y48/2wcCD1Al9V2YNvjvZ6IbRI6pNx0PdcGbRCjAQq+f7i6y+kVOOHoDoRei/h/pdpLDDVidAOPjTD9UyoOvUpRRvXVAS61lly2AZy5s76yoszj1pTV/6ChuR45L+CSkDEAPBBDrOJaWMLU9Z3i1t5XtZyhWgJIXIk4ukD8b8JvvlaZC0WTLOMomMrEKRj+dVOmKklBKuuLCayjO62iLDfkT5PLeu1vI1kVzYnVVXJ6iAD6HiHSik6h0j3GUAhHJoKHH5V3avQ3CDnWSFJ3n7wp5cu6vfpMaUBT7JSCpuLXAfZKO6fOs6NnYVwfsIQCBWGh1RW6i5e2DbYaNFAEGF1KGZdmpBKG/j4gvAH3DrStO7cs/5OiJ81e5J+LMUz7SHVkpvVMUHgX4Axdi4cGHCG/su/yj9CTbsdGrNlT4Ka9J7JRSifSry3/AhKDa3lWQrp4c46XVLx8WfGOzzZvBEXD614cNQxjFGttZjmHODQJa/LoW/XXsryhEqv8V/BmogvmwXAdO6As2P/hSCF0fRhPJAb4ivJFI6eyEBHGHeR9+oidTLwyWP/APGHwP3MCx9t8LodMcvEa5YE0q8Xenk3s/DogMhWOkat46TfpM9lXu0sJhez5TjzGJXAHTD1j3Q0f/DfR8CRG8NuzTlAN9ap0CPzBTRnPbm5G7xV1EfvGzQxsZw14ZhMbKNQCXRoRNv4c4iRN6OMkaUCS/Uppsnd8YfudEbm6koQn0bQZVLTYvC9EBA6MeAu6TnsjREQ981V67S6HbKhNd4KKXlUVDPx1ZkZNkhjQcgzX53vkPuT3ES8MGBrl4R3bQagNyzqIRTMSF+xuzXFt/oGkO1CRqiWUS4Ph6624RTCpdlJuKNlKUfVua237f9G0a2K1Qq8mUF+4289SYk6kL2r8ORkVvBu/OY4jVfRVq6QiX2HwjFNXCZwLNKaDRKJac6rOX++d6wgSsVdSRuYMy549Q+EGs+ZtJURVHMD+26yL8KR4DZPVPwdyNBhxnerPsbzJXTNOf2AwoHQOoMRXUgAG6Tzl8ZW6KjN16QZp80XLyxW+z0aXAZSVh58Ve+oCUhyaFKYzCHDZ3wFKd4VUNsZzr7+NRimH694LKsyTawMWr6WWzwnbIaYn60aAJJoCbFM8BPJeOFHE0ZA8z7SdAoq89phqYBdY7VmijyLAHVht/jz7N6YfaZ28gLE37Dqz9JlcCldSDP9iyH6GFS0OdTMEaY9PbpwFOEgeXEojhfE9Ehp3DN8lQDMFVO8saN4Xhhuasi+IBFkn/pqkKOGbYtVIoQb0pJRS4sQYrsRzqRZUMYmv47nd49aGPuG0L0K0SCjXl41FLOnEstEenRta0hR2gLr9u8qos9V6fdgDyjFWix3kXZaasHpj1INOL8wtnLOT7baLmb8bPHVJWubDBlvQEr3UzYwvYNveatv23YBq1513J2+kRpJJ7acNpRI///jhXGCUJbPJWoulEVpl1jZe8UVT4ijRbcNJJsfm6rd1SpiJhD22kNhy/8fVRjkj9/VgGHX74asvguXz0Gru/lYSz5h/IjvpDgyxNZE6vA+jUc8CO7dD9kpZ998vUv/4CXYz+WIHfw1Q3bM0U+pd7bf/bGuvAfT+JN9tASIm+4QJB9ElzCQIeHSGLhnyOajsH+CkNqRQ0CX2YZRtJ0GJrqLP149iG0kd1xgWfQxePrHVWORVs3wND+I/U5zNE8LicYXUFJBln3kQJKMZ5MhS6QLQqaH0AYdYj5M2fYxJAnm4PZeebIlm2A6J0fYRfgqTitiKeMa33HcroKHbOsFObePQaqfSxC7wKWQhmIpqKeTYV23BWM2eJm6n/qL7SeYIoq1VZH31wnkAPPiWHBezwPl1v2klNsedDeV6PLO0nqw28TyNgNT8JpgDQ2ZGOIn3unxolbg68oJbH4RgwLMoY4Fp1whcLfhOZrLbqXms2O9CBJjUoO5CmyNAFhqVdfToXzyNQlffb9GrSFNazC27gPXM6ql8M9rW9i/I/jNIyonP6TsY601Qb8dxfM9QwlMH8Gh/voWCloTPsAz3OD6DSN7zH2owmaRk0G9mpLTMee1hQYFO4ZEmQqwoA9SrnUzz0v7IOb7rGdc9ee7KZZKyLsVzcvZbiwj74jQv9wY7p558fboYtfz2Ak4bCUrZs2TFlO8huFBbhWDdyvwDulQXJ4d4++j3jYpesUzMSmc4o59uIL/3hJUEf5C0TEjX4ep/64qra6tCL1nS5mQnURJCqnJZEZ8eeZFbVlZgbECL+zWiCSi0lu/C/hnUGAsm2YOAtlshpJYeuwm7sHeZMew8FFZho5Eo46dyyqETfaRxixrL/vGvrPo0cOvzUgoqX476JxsvPzThI1buxdXsKDiKNiu4hkRerK+br/zuAqdCXdPUozBlfMi5Wl5IZPZrGC6R354LtX5UJuWR5TeSizSfGlAhtUDp7hn5mTON/sRU9sdlEnY3ZI9dli4ahVePDkpr180b6HCR5n0OtSlo0J5hXCjW0ohgCP3xMexuVJ/5MosVTQxS2FUfoEwwiMRipuDIEvonsYNIRNFaeeCG2BSjVt3TKs1xPUS9E5eyVKVpxT1pBPd6DYNxK9ICLkFMyvO1xydEgGgkxsyxEr1RuxXsxjOk7RPnGzVcrtvB6W8GhnXAwtTFG+FUTXtGCZD1J7hLfwacOy9u3jrUMxmkjg7mNelATRbVnx4aLfaxQHys8oBHR/FYNRbmqpCA7BNoAQ4WcM0FbcyEIGtmNJ2nqucyegYQLkZbJBg0YdS6u8RHycHuZIqALBVyucHnJj7QV468/nkJ04+ODqUMtMK4aO/GduUTO/VoIrKPWv8Wl01CzXtGrVRHsrsQdvAerop3ZTeH0ij+rMWp0N1ij0tVigiIEDXE4uCcm5hKMG76XNDckbx3N/G9LRoVBCPA37dFXNd5KlqZGqEZGElRRPeITNh6OXcboss9956nYypMnfFDAsvWVhuUeV0kO5ohbauJt4kBC3SPivJlWJ/FcPmIO4brDt/3Tfp8iODd1inutQLln+QfHYD5Sy1kYSRw4JMYlqy80y2RHj+nafYO2Mqw8d14Xl/Xj1rxXFyCl0TqmpkZDBgO8GpXKQ8h5ix3BgvOlzR+B15J0GaZoWp3WFUnDlLjmwAmAmb+IANN0CU2Wj7wY/BY9PDuSJp4ur2r6K9g0mPZ9VmZNrrybVJAl4wB1k42TUjI0RE8221IR/+GNJm8yq5JLW79VnHMCxiDspMKCvBhbWnilw2RfQE7UgmB+cEyjBSFQRq460UB2HsUu/4ZE6OYFiyAyvvCmhoxa7n3oHGwzjCcDYs7lAcVOt1gg0oCjR6GLP6C9rrwMIBjMEwE4CXFH94f+j+eX/lvi0IiXT4rsUEmxeC6KzkUqpYdeTeLcbK9B3WgEVTZyzZtoaDb/jPLoXc1F9TBD3xQMRSI3ckFCCTj6DXHrhlonH/+V3wNfMysvcbzq8WYbfqZr0rBOo/WGqcIv/+aGG+9j34AljmEGwUgpTqSBlHhPAQDan869b3LYMMefb05Eyb1XomWZoNRdgAYTTgZuIAAAASBxt/jsHAZTAv61cBREOg7TZLoB8u4AXjxpQcqgLRloR53TkhlVYYRp0rsLlyd11Si8g8pD10RZgD7YJRPXyYEs7YJ9ZMrVfGeO88H6DJtvCPmfkq/xgKFvz94C0XaH/IWHqGS0LyubFfUBzT7w3HuqEHr/DX8euSAp8iJxFzeeDgp6NInIFTBitEhfEj+noyAReanGQXiW7vRA/ZvGTw5PWuQfKDoubamY7PqJtlxlUJpfoDc1Wudd5x7EG2YccwkLV7oU8WwnIQJ9oskmdqrQv3rdpxFH4qaC/CE6mHCOOzKkuU0ENB1W/3T/xzR2y7fA96r6JNlilNdAJshtRWAzAotVAuCbtC1QrQ4ibStN5miiN8ZDwHe5UETkUVdWhpkjhKBkYpprff8LgjBtEIUXrRX/z9ggHjqhGFO1GAEC7/cAnMNHhehPZ8J3NjRpNzM+3scqEoQzrfZajjPCPnpK3Fl7se2kIfntDjuwT7wbxWY+GsBXuMhTDd6G81y5XlFOGt4NUsvx7lw6LaAOf4o/+LQRgNAeG/2bYIH2i4YPwRHkltc63NMnj6RCNjl0522+bTTH/rOYDkacpakWqar22IAK2w6eV0I+VUolmySquvg6hLh1/EkXo7WucWPcZQAoTmWlISLKtVWTB6BUCxE3dgSTv3BNQiPw6VFL+UYnwk1NZsuof4trFAUiiuoskV8IDteh6V4QRroJP3fvavTfxkF9BTnx3dQDRbyQQOECbBpGyAh3gudNOuik+9ZZ0YAAAAAA==",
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
