#!/usr/bin/env python3
"""
Claude IP 检测 & 32 源 IP 纯净度 / 环境自查工具 (零依赖 Python 3)
网页完整版（含 20 域名分流检测 + 6 客户端规则导出 + WebRTC 泄露检测）:
  https://vpsding.com/ip/
快捷终端单行版:
  curl -sL https://vpsding.com/check
"""
import argparse
import datetime
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

API_BASE = "https://vpsding.com/api/ip"
CLAUDE_PROBES = [
    ("claude.ai", "https://claude.ai/cdn-cgi/trace"),
    ("api.anthropic.com", "https://api.anthropic.com/"),
    ("console.anthropic.com", "https://console.anthropic.com/"),
    ("cloudflare.com", "https://www.cloudflare.com/cdn-cgi/trace"),
]
SUPPORTED_CC = {
    "US", "GB", "CA", "AU", "NZ", "JP", "KR", "SG", "TW", "DE", "FR", "NL",
    "IE", "CH", "SE", "NO", "DK", "FI", "IT", "ES", "PT", "BE", "AT", "PL",
    "CZ", "IL", "IN", "ID", "MY", "PH", "TH", "VN", "BR", "MX", "AR", "CL",
    "CO", "ZA", "AE", "SA", "TR",
}
BLOCKED_CC = {"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"}
COUNTRY_TZ_OFFSETS = {
    "US": (-10, -4), "CA": (-8, -3), "GB": (0, 1), "DE": (1, 2), "FR": (1, 2),
    "NL": (1, 2), "SG": (8, 8), "JP": (9, 9), "KR": (9, 9), "TW": (8, 8),
    "AU": (8, 11), "IN": (5.5, 5.5), "IE": (0, 1), "CH": (1, 2),
}


def c(code: str, text: str, use_color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color else str(text)


def fetch_json(url: str, timeout: float = 8.0) -> dict:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "claude-ip-check/1.0 (https://github.com/0xkaka/claude-ip-check)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def probe_url(url: str, timeout: float = 5.0) -> dict:
    t0 = time.monotonic()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; claude-ip-check/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ms = int((time.monotonic() - t0) * 1000)
            body = resp.read(2048).decode("utf-8", errors="ignore")
            kv = {}
            if "cdn-cgi/trace" in url:
                for line in body.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()
            return {"ok": True, "status": resp.status, "ms": ms, "trace": kv}
    except urllib.error.HTTPError as e:
        ms = int((time.monotonic() - t0) * 1000)
        # 401/403/404 on API root still proves TCP/TLS reachability
        return {"ok": e.code in (401, 403, 404, 405), "status": e.code, "ms": ms, "trace": {}}
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": False, "status": 0, "ms": ms, "error": str(e)[:60], "trace": {}}


def detect_ipv6_exit(timeout: float = 3.0) -> str:
    try:
        infos = socket.getaddrinfo("api64.ipify.org", 443, socket.AF_INET6, socket.SOCK_STREAM)
        if not infos:
            return ""
        fam, stype, proto, _, addr = infos[0]
        ctx = ssl.create_default_context()
        with socket.socket(fam, stype, proto) as raw:
            raw.settimeout(timeout)
            raw.connect(addr)
            with ctx.wrap_socket(raw, server_hostname="api64.ipify.org") as s:
                s.sendall(b"GET /?format=text HTTP/1.1\r\nHost: api64.ipify.org\r\nConnection: close\r\n\r\n")
                data = s.recv(1024).decode("utf-8", errors="ignore")
        body = data.split("\r\n\r\n", 1)[-1].strip()
        return body if ":" in body else ""
    except Exception:
        return ""


def local_tz_info():
    now = datetime.datetime.now().astimezone()
    off = now.utcoffset() or datetime.timedelta(0)
    hours = off.total_seconds() / 3600.0
    name = now.tzname() or f"UTC{hours:+.1f}"
    return name, hours


def proxy_env_summary() -> dict:
    keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY"]
    return {k: os.environ[k] for k in keys if os.environ.get(k)}


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Claude IP 纯净度与分流环境检测（由 VPS叮 32 源引擎驱动）"
    )
    ap.add_argument("--ip", default="", help="指定要检测的 IPv4 / IPv6 / 域名（留空则检测本机出口）")
    ap.add_argument("--fast", action="store_true", help="跳过域名连通性与 IPv6 探测，仅查 32 源 IP 评分")
    ap.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    ap.add_argument("--no-color", action="store_true", help="禁用 ANSI 彩色输出")
    args = ap.parse_args()

    use_color = (not args.no_color) and sys.stdout.isatty()
    qs = f"?q={args.ip}&src=cli" if args.ip else "?src=cli"
    try:
        ip_data = fetch_json(API_BASE + qs)
    except Exception as e:
        print(f"✗ 无法连接检测引擎 ({API_BASE}): {e}", file=sys.stderr)
        return 1

    if not ip_data.get("ok"):
        print(f"✗ 检测失败: {ip_data.get('error', '未知错误')}", file=sys.stderr)
        return 1

    proxies = proxy_env_summary()
    tz_name, tz_hours = local_tz_info()
    probes = {}
    ipv6_exit = ""
    if not args.fast and not args.ip:
        for name, url in CLAUDE_PROBES:
            probes[name] = probe_url(url)
        ipv6_exit = detect_ipv6_exit()

    geo = ip_data.get("geo") or {}
    cc = (geo.get("cc") or "").upper()
    tz_match = True
    if cc in COUNTRY_TZ_OFFSETS:
        lo, hi = COUNTRY_TZ_OFFSETS[cc]
        tz_match = lo <= tz_hours <= hi

    claude_trace_ip = (probes.get("claude.ai", {}).get("trace") or {}).get("ip", "")
    cf_trace_ip = (probes.get("cloudflare.com", {}).get("trace") or {}).get("ip", "")
    split_consistent = True
    if claude_trace_ip and ip_data.get("ip") and claude_trace_ip != ip_data.get("ip"):
        split_consistent = False

    if args.json:
        out = {
            "ip_report": ip_data,
            "local_env": {
                "timezone": tz_name,
                "utc_offset_hours": tz_hours,
                "timezone_matches_ip": tz_match,
                "proxy_env": proxies,
                "ipv6_exit": ipv6_exit,
            },
            "probes": probes,
            "claude_exit_consistent": split_consistent,
            "web_report": f"https://vpsding.com/ip/?ip={ip_data.get('ip', '')}",
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    pur = ip_data.get("purity") or {}
    score = int(pur.get("score", 0))
    tier = pur.get("tier") or ""
    cl = ip_data.get("claude") or {}
    asn = ip_data.get("asn") or {}
    sub = ip_data.get("subnet") or {}
    bls = ip_data.get("blacklists") or []
    bl_hits = int(ip_data.get("bl_hits", 0))

    sc_col = "1;32" if score >= 80 else ("1;33" if score >= 50 else "1;31")
    cl_col = "1;32" if cl.get("level") == "g" else ("1;33" if cl.get("level") == "w" else "1;31")
    bar = "█" * max(0, min(10, round(score / 10))) + "░" * (10 - max(0, min(10, round(score / 10))))

    print(c("1;36", "══════════════════════════════════════════════════════════════", use_color))
    print(c("1;37", "  Claude IP 纯净度 & 本地环境自查 (VPS叮 32 源引擎)", use_color))
    print(c("1;36", "══════════════════════════════════════════════════════════════", use_color))
    loc = " · ".join([x for x in [geo.get("country"), geo.get("region"), geo.get("city")] if x]) or "未知"
    native_txt = "原生 IP" if ip_data.get("native") else "广播/非原生"
    print(f"  出口 IP   : {c('1;37', ip_data.get('ip', ''), use_color)}  (IPv{ip_data.get('v', 4)} · {native_txt} · {ip_data.get('kind', '')})")
    print(f"  地区归属  : {loc} [{cc}]")
    print(f"  ASN 机构  : AS{asn.get('asn', '?')} · {asn.get('org', '')}")
    if cc in BLOCKED_CC:
        print(f"  地区可用  : {c('1;31', f'✗ {cc} 属于 Anthropic 不支持/高危地区，禁止直连登录 Claude', use_color)}")
    elif cc in SUPPORTED_CC:
        print(f"  地区可用  : {c('1;32', f'✓ {cc} 属于 Claude 官方支持地区', use_color)}")
    else:
        cc_label = cc or "未知"
        print(f"  地区可用  : {c('1;33', f'! {cc_label} 请核对 Anthropic 官方支持国家列表', use_color)}")

    print(c("2", "──────────────────────────────────────────────────────────────", use_color))
    print(f"  纯净评分  : {c(sc_col, f'{score:3d} / 100 [{tier}]', use_color)}  [{c(sc_col, bar, use_color)}]")
    print(f"  Claude    : {c(cl_col, cl.get('label', ''), use_color)} — {cl.get('note', '')}")
    hit_names = [b.get("name") or b.get("id") for b in bls if b.get("hit")]
    bl_txt = c("32", f"0 / {len(bls) or 25} 全清白", use_color) if bl_hits == 0 else c("31", f"{bl_hits} / {len(bls) or 25} 命中 ({'、'.join(hit_names[:4])})", use_color)
    print(f"  黑名单    : {bl_txt}")
    if sub.get("cidr"):
        s_col = "32" if sub.get("dirty", 0) == 0 else ("33" if sub.get("pct", 0) < 15 else "31")
        sub_txt = f"{sub['cidr']} · {sub.get('dirty', 0)}/{sub.get('total', 256)} 污染 ({sub.get('pct', 0):.1f}%)"
        print(f"  同 /24 段 : {c(s_col, sub_txt, use_color)}")

    if not args.fast and not args.ip:
        print(c("2", "──────────────────────────────────────────────────────────────", use_color))
        tz_col = "32" if tz_match else "33"
        tz_tip = "与出口地区对齐" if tz_match else f"本地为 {tz_name}(UTC{tz_hours:+.1f})，与出口 [{cc}] 存在时差，浏览器建议对齐时区"
        print(f"  时区校验  : {c(tz_col, tz_tip, use_color)}")
        print(f"  代理变量  : {', '.join(f'{k}={v}' for k, v in proxies.items()) if proxies else '未设置终端代理环境变量（可能走 TUN/透明代理或直连）'}")
        if ipv6_exit:
            print(f"  IPv6 检测 : {c('33', f'检测到 IPv6 出口 {ipv6_exit}（请确认 Claude 分流规则已覆盖或禁用 IPv6 防漏）', use_color)}")
        else:
            print(f"  IPv6 检测 : {c('32', '未检测到直连 IPv6 出口泄露', use_color)}")

        print(c("2", "──────────────────────────────────────────────────────────────", use_color))
        print("  Claude 核心域名连通性与出口一致性:")
        for name, res in probes.items():
            st = res.get("status", 0)
            ms = res.get("ms", 0)
            tr = res.get("trace") or {}
            extra = f" · 出口 {tr['ip']} ({tr.get('loc', '')})" if tr.get("ip") else ""
            if res.get("ok"):
                print(f"    {c('32', '✓', use_color)} {name:<24} HTTP {st:<3} {ms:>4}ms{extra}")
            else:
                err = res.get("error") or f"HTTP {st}"
                print(f"    {c('31', '✗', use_color)} {name:<24} {err} ({ms}ms)")
        if claude_trace_ip and cf_trace_ip and claude_trace_ip != cf_trace_ip:
            print(c("33", f"  ! 注意: claude.ai 出口 ({claude_trace_ip}) 与 cloudflare.com 出口 ({cf_trace_ip}) 不同，请确认是否为主动分流。", use_color))

    print(c("1;36", "══════════════════════════════════════════════════════════════", use_color))
    print(f"  网页完整 20 域名 Claude 分流检测 & 6 客户端规则导出:")
    web_url = f"https://vpsding.com/ip/?ip={ip_data.get('ip', '')}"
    print(f"  {c('4;36', web_url, use_color)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
