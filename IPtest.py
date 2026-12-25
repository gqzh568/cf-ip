"""
Cloudflare优选IP采集器（精简版）
只生成两个文件：
- IPlist-Pro.txt：IP:端口 列表（443 和 8443 各一行）
- Senflare-Pro.txt：IP:端口#国家编号（443 和 8443 各一行）
"""
import os
import time
import socket
import json
import ipaddress
import logging
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s',
                    handlers=[logging.StreamHandler()])
logger = logging.getLogger(__name__)

CONFIG = {
    "domains": [
        'lax.xxxxxxxx.nyc.mn',
        'nrt.xxxxxxxx.nyc.mn',
        'fra.xxxxxxxx.nyc.mn',
        'saas.sin.fan',
        'cloudflare-ip.mofashi.ltd',
    ],
    "test_ports": [443, 8443],
    "output_ports": [443, 8443],
    "api_timeout": 5,
    "max_workers": 15,
    "batch_size": 10,
    "cache_ttl_hours": 168,
    "max_ips": 100,
}

region_cache = {}
session = requests.Session()
session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36'})
adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=20, max_retries=3)
session.mount('http://', adapter)
session.mount('https://', adapter)

# ===== 缓存 =====
def load_region_cache():
    global region_cache
    if os.path.exists('Cache.json'):
        try:
            with open('Cache.json', encoding='utf-8') as f:
                region_cache = json.load(f)
            logger.info(f"📦 加载缓存 {len(region_cache)} 条")
        except Exception:
            region_cache = {}

def save_region_cache():
    try:
        with open('Cache.json', 'w', encoding='utf-8') as f:
            json.dump(region_cache, f, ensure_ascii=False)
    except Exception:
        pass

def cache_valid(ts):
    try:
        return datetime.now() - datetime.fromisoformat(ts) < timedelta(hours=CONFIG["cache_ttl_hours"])
    except Exception:
        return False

# ===== 域名解析（唯一 IP 来源）=====
PLAIN_DOH = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://doh.pub/dns-query",
    "https://dns.nextdns.io/dns-query",
]

def _doh_answers(name, base):
    try:
        r = session.get(base, params={"name": name, "type": "A"},
                        headers={"accept": "application/dns-json"}, timeout=15)
        return r.json().get("Answer") or [] if r.status_code == 200 else []
    except Exception:
        return []

def _is_public_ipv4(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global and not ip.is_multicast

def _collect(answers, ips, cnames):
    for a in answers:
        data = str(a.get("data", "")).strip().rstrip(".")
        if a.get("type") == 1 and _is_public_ipv4(data):
            ips.add(data)
        elif a.get("type") == 5:
            cnames.add(data)

def resolve_domain_ips(domain):
    targets = {domain}
    for _ in range(8):
        nxt = set()
        for name in list(targets):
            ips, cnames = set(), set()
            for base in PLAIN_DOH:
                _collect(_doh_answers(name, base), ips, cnames)
            nxt |= cnames
        if not nxt:
            break
        targets = nxt
    ips, cnames = set(), set()
    for name in {domain} | targets:
        for base in PLAIN_DOH:
            _collect(_doh_answers(name, base), ips, cnames)
    return ips

# ===== TCP 检测（443 / 8443）=====
def test_ip(ip):
    """返回 (可用端口列表, 最低延迟ms)"""
    ok_ports, min_delay = [], float('inf')
    for port in CONFIG["test_ports"]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(3)
                t = time.time()
                if s.connect_ex((ip, port)) == 0:
                    ok_ports.append(port)
                    min_delay = min(min_delay, round((time.time() - t) * 1000))
        except Exception:
            continue
    return ok_ports, (min_delay if ok_ports else 0)

def test_concurrently(ips):
    results = []  # (ip, ok_ports, delay)
    for i in range(0, len(ips), CONFIG["batch_size"]):
        batch = ips[i:i + CONFIG["batch_size"]]
        with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as ex:
            futs = {ex.submit(test_ip, ip): ip for ip in batch}
            for fut in as_completed(futs, timeout=30):
                ip = futs[fut]
                try:
                    ports, delay = fut.result()
                except Exception:
                    ports, delay = [], 0
                if ports:
                    results.append((ip, ports, delay))
                    logger.info(f"🎯 {ip} 端口{ports} 延迟{delay}ms")
                else:
                    logger.info(f"❌ {ip} 不可用")
    return results

# ===== 国家编号 =====
def get_country_code(ip):
    if ip in region_cache:
        d = region_cache[ip]
        if isinstance(d, dict) and cache_valid(d.get('timestamp', '')):
            return d['region']
        if isinstance(d, str):
            return d
    code = 'Unknown'
    try:
        r = session.get(f'https://api.ipinfo.io/lite/{ip}?token=2cb674df499388', timeout=CONFIG["api_timeout"])
        if r.status_code == 200:
            code = r.json().get('country_code', '').upper() or code
    except Exception:
        pass
    if code == 'Unknown':
        try:
            r = session.get(f'http://ip-api.com/json/{ip}?fields=status,countryCode', timeout=CONFIG["api_timeout"])
            if r.json().get('status') == 'success':
                code = r.json().get('countryCode', '').upper() or code
        except Exception:
            pass
    region_cache[ip] = {'region': code, 'timestamp': datetime.now().isoformat()}
    return code

def main():
    start = time.time()
    for f in ('IPlist-Pro.txt', 'Senflare-Pro.txt'):
        if os.path.exists(f):
            os.remove(f)

    logger.info("📥 解析域名采集 IP")
    all_ips = []
    for domain in CONFIG["domains"]:
        ips = resolve_domain_ips(domain)
        all_ips.extend(sorted(ips))
        logger.info(f"✅ {domain} -> {len(ips)} 个")
    unique = sorted(set(all_ips), key=lambda x: [int(p) for p in x.split('.')])[:CONFIG["max_ips"]]
    logger.info(f"🔢 去重后 {len(unique)} 个")
    if not unique:
        logger.warning("没有采集到 IP，结束")
        return

    logger.info("🔍 TCP 检测 443/8443")
    available = test_concurrently(unique)
    available.sort(key=lambda x: x[2])  # 延迟低的在前
    if not available:
        logger.warning("无可用 IP，结束")
        return

    logger.info("🌍 识别国家编号")
    with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as ex:
        codes = list(ex.map(lambda x: get_country_code(x[0]), available))

    ip_lines, sen_lines = [], []
    for (ip, ok_ports, delay), code in zip(available, codes):
        for port in CONFIG["output_ports"]:
            if port in ok_ports:
                ip_lines.append(f"{ip}:{port}")
                sen_lines.append(f"{ip}:{port}#{code}")

    with open('IPlist-Pro.txt', 'w', encoding='utf-8') as f:
        f.write('\n'.join(ip_lines))
    with open('Senflare-Pro.txt', 'w', encoding='utf-8') as f:
        f.write('\n'.join(sen_lines))
    save_region_cache()
    logger.info(f"📄 IPlist-Pro.txt {len(ip_lines)} 条，Senflare-Pro.txt {len(sen_lines)} 条")
    logger.info(f"⏱️ 总耗时 {round(time.time() - start, 2)} 秒")

if __name__ == "__main__":
    load_region_cache()
    try:
        main()
    except KeyboardInterrupt:
        logger.info("已中断")
    except Exception as e:
        logger.error(f"运行出错: {e}")
        raise
