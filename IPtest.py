import os
import time
import socket
import json
import ipaddress
import logging
import ssl
import re
from urllib.parse import urlparse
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
        'cloudflare.182682.xyz',
        'cf.3666888.xyz',
        'cloudflare-ip.mofashi.ltd',
        'saas.sin.fan',
        'skk.moe',
        'bestcf.030101.xyz',
        'cf.877774.xyz',
        'yg1.ygkkk.dpdns.org',
        'cf.090227.xyz',
        'cf.tencentapp.cn',
        'ip.skk.moe',
        'cmcc.vvvv.ee',
        'cf.468123.xyz',
        'cloudflare.468123.xyz',
        'yx.cf.090227.xyz',
        'asia.877774.xyz',
        'na.877774.xyz',
        'fn.130519.xyz',
        'da.mfa.gov.ua',
        '1.cloudflare.19931110.xyz',
        'down.anycast.mom',
        'cf-cname.xingpingcn.top',
        'nova21.cf.090227.xyz',
    ],
    "test_ports": [443],
    "output_ports": [443],
    "api_timeout": 5,
    "max_workers": 15,
    "batch_size": 10,
    "cache_ttl_hours": 168,
    "max_ips": 0,          # 0=采集总量不设上限
    "per_country_top": 4,  # 同一国家地区取测速前N个
    "speed_url": "https://speed.cloudflare.com/__down?bytes=99999999",
    "speed_test_seconds": 5,   # 每个IP最多测5秒
    "speed_workers": 5,        # 测速并发（别太高，会互相抢带宽）
    "upstream_urls": [
        'https://bestcf.pages.dev/tiancheng/mini.txt',
        'https://bestcf.pages.dev/uouin/all.txt',
        'https://bestcf.pages.dev/xinyitang3/ipv4.txt',
        'https://bestcf.pages.dev/cfyes/ipv4.txt',
        'https://bestcf.pages.dev/wetest/ipv4.txt',
        'https://bestcf.pages.dev/lzj/all.txt',
        'https://bestcf.pages.dev/tiancheng/sg.txt',
        'https://bestcf.pages.dev/tiancheng2/all.txt',
        'https://bestcf.pages.dev/gslege/Cfxyz.txt',
    ],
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

# ===== TCP 检测（443）=====
def test_ip(ip, extra_ports=()):
    """返回 (可用端口列表, 最低延迟ms)"""
    ok_ports, min_delay = [], float('inf')
    for port in sorted(set(CONFIG["test_ports"]) | set(extra_ports)):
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

def test_concurrently(ips, extra_ports_map=None):
    extra_ports_map = extra_ports_map or {}
    results = []  # (ip, ok_ports, delay)
    for i in range(0, len(ips), CONFIG["batch_size"]):
        batch = ips[i:i + CONFIG["batch_size"]]
        with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as ex:
            futs = {ex.submit(test_ip, ip, extra_ports_map.get(ip, ())): ip for ip in batch}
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


# ===== 下载测速（直连 IP，SNI 用测速域名）=====
def speed_test_ip(ip, port):
    """直连 ip:port 下载测速文件，返回 Mbps，失败返回 0"""
    u = urlparse(CONFIG["speed_url"])
    host = u.hostname
    path = u.path + ('?' + u.query if u.query else '')
    ctx = ssl._create_unverified_context()
    total = 0
    start = time.time()
    try:
        raw = socket.create_connection((ip, port), timeout=5)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        tls.settimeout(5)
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
        tls.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:  # 跳过响应头
            chunk = tls.recv(65536)
            if not chunk:
                return 0
            buf += chunk
        total += len(buf.split(b"\r\n\r\n", 1)[1])
        deadline = start + CONFIG["speed_test_seconds"]
        while time.time() < deadline:
            chunk = tls.recv(262144)
            if not chunk:
                break
            total += len(chunk)
        tls.close()
    except Exception as e:
        logger.debug(f"测速失败 {ip}:{port} {str(e)[:40]}")
        return 0
    elapsed = time.time() - start
    return round(total * 8 / elapsed / 1_000_000, 2) if elapsed > 0 and total else 0

def speed_test_concurrently(available):
    """available: [(ip, ok_ports, delay)] -> [(ip, ok_ports, delay, mbps)]，按速度降序"""
    def job(item):
        ip, ports, delay = item
        mbps = speed_test_ip(ip, ports[0])
        logger.info(f"⚡ {ip}:{ports[0]} {mbps} Mbps（延迟{delay}ms）")
        return (ip, ports, delay, mbps)
    with ThreadPoolExecutor(max_workers=CONFIG["speed_workers"]) as ex:
        results = list(ex.map(job, available))
    results.sort(key=lambda x: (-x[3], x[2]))
    return results

# ===== 国家编号 =====
COUNTRY_NAMES = {
    'US':'美国','CA':'加拿大','MX':'墨西哥','BR':'巴西','AR':'阿根廷','CL':'智利','CO':'哥伦比亚',
    'GB':'英国','UK':'英国','FR':'法国','DE':'德国','IT':'意大利','ES':'西班牙','NL':'荷兰',
    'RU':'俄罗斯','SE':'瑞典','CH':'瑞士','BE':'比利时','AT':'奥地利','PL':'波兰','DK':'丹麦',
    'NO':'挪威','FI':'芬兰','PT':'葡萄牙','IE':'爱尔兰','UA':'乌克兰','CZ':'捷克','GR':'希腊',
    'HU':'匈牙利','RO':'罗马尼亚','TR':'土耳其','BG':'保加利亚','LT':'立陶宛','LV':'拉脱维亚',
    'EE':'爱沙尼亚','LU':'卢森堡','HR':'克罗地亚','RS':'塞尔维亚','SK':'斯洛伐克','SI':'斯洛文尼亚',
    'CN':'中国','HK':'中国香港','TW':'中国台湾','MO':'中国澳门','JP':'日本','KR':'韩国','SG':'新加坡',
    'IN':'印度','ID':'印度尼西亚','MY':'马来西亚','TH':'泰国','PH':'菲律宾','VN':'越南',
    'PK':'巴基斯坦','BD':'孟加拉','KZ':'哈萨克斯坦','IL':'以色列','SA':'沙特阿拉伯','AE':'阿联酋',
    'QA':'卡塔尔','KW':'科威特','IQ':'伊拉克','IR':'伊朗','UZ':'乌兹别克斯坦','MN':'蒙古',
    'NP':'尼泊尔','LK':'斯里兰卡','MM':'缅甸','LA':'老挝','KH':'柬埔寨','BN':'文莱',
    'AU':'澳大利亚','NZ':'新西兰','FJ':'斐济','ZA':'南非','EG':'埃及','NG':'尼日利亚','KE':'肯尼亚',
    'MA':'摩洛哥','DZ':'阿尔及利亚','TN':'突尼斯','IS':'冰岛','MT':'马耳他','CY':'塞浦路斯',
    'Unknown':'未知',
}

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


# ===== 链接上游：取 IP:端口 =====
def fetch_upstream_ips():
    """返回 {ip: {port,...}}"""
    result = {}
    for url in CONFIG.get("upstream_urls", []):
        try:
            r = session.get(url, timeout=15)
            if r.status_code != 200:
                logger.warning(f"⚠️ 上游 {url} 状态码 {r.status_code}")
                continue
            count = 0
            for line in r.text.splitlines():
                m = re.match(r'\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\b', line)
                if not m:
                    continue
                ip, port = m.group(1), int(m.group(2))
                if _is_public_ipv4(ip) and port == 443:
                    result.setdefault(ip, set()).add(port)
                    count += 1
            logger.info(f"✅ 上游 {url} -> {count} 条 IP:端口")
        except Exception as e:
            logger.warning(f"⚠️ 上游 {url} 获取失败: {str(e)[:50]}")
    return result

def main():
    start = time.time()
    for f in ('ip1.txt', 'ip2.txt'):
        if os.path.exists(f):
            os.remove(f)

    logger.info("📥 解析域名采集 IP")
    all_ips = []
    for domain in CONFIG["domains"]:
        ips = resolve_domain_ips(domain)
        all_ips.extend(sorted(ips))
        logger.info(f"✅ {domain} -> {len(ips)} 个")
    upstream = fetch_upstream_ips()
    all_ips.extend(upstream.keys())
    unique = sorted(set(all_ips), key=lambda x: [int(p) for p in x.split('.')])
    if CONFIG["max_ips"]:
        unique = unique[:CONFIG["max_ips"]]
    logger.info(f"🔢 去重后 {len(unique)} 个")
    if not unique:
        logger.warning("没有采集到 IP，结束")
        return

    logger.info(f"🔍 TCP 检测 {CONFIG['test_ports']}")
    available = test_concurrently(unique, upstream)
    available.sort(key=lambda x: x[2])  # 延迟低的在前
    if not available:
        logger.warning("无可用 IP，结束")
        return

    logger.info(f"⚡ 下载测速 {CONFIG['speed_url']}")
    available = speed_test_concurrently(available)

    logger.info("🌍 识别国家编号")
    with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as ex:
        codes = list(ex.map(lambda x: get_country_code(x[0]), available))

    # 同一国家地区只取测速前N个（available 已按速度排序）
    seen, kept, kept_codes = {}, [], []
    for item, code in zip(available, codes):
        if seen.get(code, 0) >= CONFIG["per_country_top"]:
            continue
        seen[code] = seen.get(code, 0) + 1
        kept.append(item); kept_codes.append(code)
    available, codes = kept, kept_codes
    logger.info(f"🏆 每国前{CONFIG['per_country_top']}个，共保留 {len(available)} 个IP，覆盖 {len(seen)} 个国家地区")

    ip_lines, sen_lines = [], []
    for (ip, ok_ports, delay, mbps), code in zip(available, codes):
        for port in ok_ports:
                ip_lines.append(f"{ip}:{port}")
                sen_lines.append(f"{ip}:{port}#{COUNTRY_NAMES.get(code, code)}{code if code != 'Unknown' else '' }")

    with open('ip1.txt', 'w', encoding='utf-8') as f:
        f.write('\n'.join(ip_lines))
    with open('ip2.txt', 'w', encoding='utf-8') as f:
        f.write('\n'.join(sen_lines))
    save_region_cache()
    logger.info(f"📄 ip1.txt {len(ip_lines)} 条，ip2.txt {len(sen_lines)} 条")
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
