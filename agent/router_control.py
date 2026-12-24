"""Kontrol router: MikroTik RouterOS API, SSH info & mode router universal.

Mode yang didukung (v14):
    1. Router Standar / Universal — brand apapun (TP-Link, Huawei, ZTE,
       FiberHome, Asus, OpenWrt, Ubiquiti, ISP). Tidak ada API publik,
       jadi blokir bersifat panduan manual via halaman admin router.
    2. MikroTik RouterOS — API TCP (default 8728/8729) untuk rule
       firewall drop otomatis + info SSH (port 22).

Blokir hanya boleh berjalan saat ada sesi router terverifikasi yang
cocok dengan gateway aktif (lihat router_control.session_status).
"""

import hashlib
import json
import logging
import socket
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("netguard.router")

DEFAULT_API_PORT = 8728
_TIMEOUT = 6.0

# Port manajemen yang di-probe saat auto-deteksi router
_MANAGE_PORTS = (8728, 8729, 22, 80, 443, 8291)
_PORT_NAMES = {
    8728: "MikroTik API", 8729: "MikroTik API-SSL", 22: "SSH",
    80: "Web Admin (HTTP)", 443: "Web Admin (HTTPS)", 8291: "Winbox",
}

# Brand router universal untuk Mode Universal Multi-Router
ROUTER_BRANDS = {
    "auto": "Auto-Deteksi",
    "tp-link": "TP-Link",
    "huawei": "Huawei",
    "zte": "ZTE",
    "fiberhome": "FiberHome",
    "asus": "ASUS",
    "openwrt": "OpenWrt",
    "ubiquiti": "Ubiquiti",
    "isp": "Router ISP / Umum",
}

# Petunjuk blokir manual per brand (Mode Universal — tanpa API)
_BRAND_BLOCK_GUIDE = {
    "tp-link": "Buka http://{ip} > Advanced > Security > Access Control > IP & MAC Binding, atau akses Control > HomeCare > Parental Controls untuk blokir per perangkat.",
    "huawei": "Buka http://{ip} > Advanced Settings > WLAN Settings > MAC Filter, atau Security > Access Control untuk memblokir MAC.",
    "zte": "Buka http://{ip} > Network > WLAN > MAC Filter / Access Control untuk memblokir perangkat.",
    "fiberhome": "Buka http://{ip} > Network > WLAN > Wireless MAC Filter untuk memblokir perangkat.",
    "asus": "Buka http://{ip} > Advanced Settings > Wireless > Wireless MAC Filter, set ke Enable.",
    "openwrt": "Buka http://{ip} > Network > Wireless > Wireless MAC Filter (luci) atau edit /etc/config/wireless.",
    "ubiquiti": "Buka UniFi Controller > Clients > pilih perangkat > Block (pengaturan blokir ada di controller, bukan halaman router).",
    "isp": "Buka halaman admin router (http://{ip} atau gateway dari label modem) > cari menu MAC Filter / Access Control / Parent Control.",
    "auto": "Buka http://{ip} > cari menu MAC Filter / Access Control / Parent Control / Device Blocklist di firmware router Anda.",
}


def _probe_tcp(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def detect_gateway_info() -> Dict:
    """Deteksi gateway aktif + MAC vendor + port manajemen terbuka.

    Dipakai endpoint /api/router/detect — zero-config, tanpa input user.
    """
    out: Dict = {"ok": False, "gateway_ip": "", "gateway_mac": "", "ports": []}
    try:
        from agent import scanner as _scanner

        gw = _scanner.detect_gateway() or ""
        if not gw:
            return out
        out["gateway_ip"] = gw
        try:
            out["gateway_mac"] = (_scanner._get_arp_cache_mac(gw) or "").upper()
        except Exception:
            out["gateway_mac"] = ""
        try:
            out["gateway_vendor"] = _scanner.mac_vendor(out["gateway_mac"]) \
                if out["gateway_mac"] else ""
        except Exception:
            out["gateway_vendor"] = ""
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=len(_MANAGE_PORTS)) as pool:
            open_flags = list(pool.map(lambda p: _probe_tcp(gw, p), _MANAGE_PORTS))
        out["ports"] = [
            {"port": p, "name": _PORT_NAMES[p], "open": ok}
            for p, ok in zip(_MANAGE_PORTS, open_flags)
        ]
        open_ports = {p["port"] for p in out["ports"] if p["open"]}
        if 8728 in open_ports or 8729 in open_ports:
            out["suggested_mode"] = "mikrotik"
        elif open_ports & {22, 80, 443, 8291}:
            out["suggested_mode"] = "universal"
        else:
            out["suggested_mode"] = "universal"
        # Fingerprint upstream multi-signal (cached 120 dtk)
        try:
            up = fingerprint_upstream()
            out["upstream"] = up
            # Mode disarankan ikut kategori fingerprint
            cat = up.get("source_category", "")
            if cat == "mikrotik":
                out["suggested_mode"] = "mikrotik"
        except Exception:
            pass
        out["ok"] = True
    except Exception as exc:
        logger.warning("Deteksi router gagal: %s", exc)
        out["error"] = str(exc)
    return out


# ---------------------------------------------------------------------
# Mesin fingerprint infrastruktur upstream (v14.1)
# ---------------------------------------------------------------------
_UPSTREAM_PORTS = (8728, 8729, 8291, 22, 80, 443, 7547, 62078, 139, 445, 53)
_UPSTREAM_PORT_NAMES = {
    8728: "MikroTik API", 8729: "MikroTik API-SSL", 8291: "Winbox",
    22: "SSH", 80: "Web Admin HTTP", 443: "Web Admin HTTPS",
    7547: "TR-069 (CPE WAN)", 62078: "iPhone Sync (iOS)",
    139: "NetBIOS/SMB", 445: "SMB", 53: "DNS",
}

_ONT_VENDORS = ("huawei", "zte", "fiberhome", "nokia", "alcatel", "dasan",
                "ruijie", "hioso", "cdata", "vsol", "gpon", "calix")
_CONSUMER_VENDORS = ("tp-link", "tp link", "asus", "ubiquiti", "ubnt",
                     "d-link", "dlink", "tenda", "mercusys", "netgear",
                     "linksys", "netcore", "totolink", "xiaomi", "openwrt",
                     "netis", "tenda", "cudy", "gl-inet", "grandstream")
_MIKROTIK_VENDORS = ("mikrotik", "routerboard", "mellow hit")
_SWITCH_VENDORS = ("cisco", "hewlett packard", "aruba", "juniper", "zyxel",
                   "avaya", "extreme networks", "ruijie", "h3c", "d-link",
                   "netgear", "tp-link", "ubiquiti")
_VM_VENDORS = ("vmware", "virtualbox", "innotek", "parallels", "qemu",
               "xen", "virtual", "docker", "proxmox", "red hat", "oracle",
               "microsoft hyper-v", "00:15:5d")
_AP_VENDORS = ("ubiquiti", "tp-link", "netgear", "linksys", "asus",
               "tenda", "mercusys", "d-link", "netis", "avm", "fritz!box",
               "zyxel", "cudy", "gl-inet")

_UPSTREAM_CACHE: Dict = {"at": 0.0, "data": None}
_UPSTREAM_TTL = 120.0


def _is_laa_mac(mac: str) -> bool:
    """Bit locally-administered (bit ke-2 oktet pertama) = MAC acak/virtual."""
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


def _http_probe(ip: str, port: int, timeout: float = 1.0) -> Dict:
    """Ambil <title> + header Server dari halaman admin HTTP/HTTPS."""
    out: Dict = {"ok": False, "title": "", "server": "", "body": ""}
    try:
        import http.client
        import ssl
        if port == 443:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "NetGuard/14.1"})
        resp = conn.getresponse()
        body = resp.read(8192).decode("utf-8", errors="ignore")
        out["server"] = resp.getheader("Server") or ""
        out["ok"] = resp.status < 500
        import re as _re
        m = _re.search(r"<title[^>]*>(.*?)</title>", body, _re.I | _re.S)
        if m:
            out["title"] = _re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        out["body"] = body[:4000]
        conn.close()
    except Exception:
        pass
    return out


def _ssdp_probe(ip: str, timeout: float = 1.2) -> Dict:
    """Unicast M-SEARCH SSDP ke gateway; parse ST/SERVER/LOCATION."""
    out: Dict = {"ok": False, "st": "", "server": "", "location": ""}
    try:
        msg = (
            "M-SEARCH * HTTP/1.1\r\nHOST: %s:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n" % ip
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(msg.encode(), (ip, 1900))
            data, _ = sock.recvfrom(8192)
        text = data.decode("utf-8", errors="ignore")
        headers = {}
        for line in text.split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().upper()] = v.strip()
        out["st"] = headers.get("ST", "")
        out["server"] = headers.get("SERVER", "")
        out["location"] = headers.get("LOCATION", "")
        out["ok"] = bool(out["st"] or out["server"])
        # Ambil device description XML (manufacturer/modelName/deviceType)
        loc = out["location"]
        if loc.startswith("http"):
            import urllib.request
            try:
                req = urllib.request.Request(loc, headers={"User-Agent": "NetGuard/14.1"})
                xml = urllib.request.urlopen(req, timeout=1.2).read(16384).decode(
                    "utf-8", errors="ignore")
                out["xml"] = xml
                import re as _re
                for tag, key in (("deviceType", "devicetype"),
                                 ("manufacturer", "manufacturer"),
                                 ("modelName", "modelname"),
                                 ("modelNumber", "modelnumber"),
                                 ("friendlyName", "friendlyname")):
                    m = _re.search(r"<%s>(.*?)</%s>" % (tag, tag), xml, _re.I | _re.S)
                    if m:
                        out[key] = _re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            except Exception:
                pass
    except Exception:
        pass
    return out


def _mdns_probe(ip: str, timeout: float = 1.0) -> Dict:
    """Query mDNS/Bonjour minimal ke gateway (PTR _services._dns-sd)."""
    out: Dict = {"ok": False, "services": []}
    try:
        # DNS query header + pertanyaan PTR _services._dns-sd._udp.local
        qname = b""
        for part in "_services._dns-sd._udp.local".split("."):
            qname += bytes([len(part)]) + part.encode()
        qname += b"\x00"
        query = (
            b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" +
            qname + b"\x00\x0c\x00\x01"
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (ip, 5353))
            data, _ = sock.recvfrom(8192)
        out["ok"] = len(data) > 12
        # Ekstrak nama layanan dari jawaban (kasar, ASCII saja)
        import re as _re
        names = _re.findall(rb"[ -~]{4,60}", data)
        for n in names:
            s = n.decode("ascii", errors="ignore")
            if "_" in s and ("._tcp" in s or "._udp" in s):
                out["services"].append(s[:80])
        out["services"] = list(dict.fromkeys(out["services"]))[:12]
    except Exception:
        pass
    return out


def _ping_ttl(ip: str, timeout_ms: int = 900) -> Dict:
    """Ping sekali untuk TTL (petunjuk OS) + hop count ke 1.1.1.1."""
    out: Dict = {"ok": False, "ttl": 0, "rtt_ms": 0.0,
                 "ext_ttl": 0, "ext_hops": 0}
    try:
        import subprocess
        import re as _re
        for target, key in ((ip, "ttl"), ("1.1.1.1", "ext_ttl")):
            try:
                r = subprocess.run(
                    ["ping", "-n", "1", "-w", str(timeout_ms), target],
                    capture_output=True, text=True, timeout=3)
                m = _re.search(r"TTL=(\d+)", r.stdout or "")
                mm = _re.search(r"(?:time[=<]|Average)[^\d]*(\d+)\s*ms", r.stdout or "")
                if m:
                    out[key] = int(m.group(1))
                    if key == "ttl" and mm:
                        out["rtt_ms"] = float(mm.group(1))
                    out["ok"] = True
            except Exception:
                continue
        # Hop count perkiraan dari TTL balasan (TTL awal umum 64/128/255)
        if out["ext_ttl"]:
            for base in (255, 128, 64):
                if out["ext_ttl"] <= base:
                    out["ext_hops"] = base - out["ext_ttl"]
                    break
    except Exception:
        pass
    return out


def _tracert_hops(timeout: float = 5.0) -> List[str]:
    """Daftar hop IP dari tracert terbatas ke 1.1.1.1 (maks 4 hop)."""
    import subprocess
    import re as _re
    hops: List[str] = []
    try:
        r = subprocess.run(
            ["tracert", "-d", "-h", "4", "-w", "500", "1.1.1.1"],
            capture_output=True, text=True, timeout=timeout)
        for line in (r.stdout or "").splitlines():
            m = _re.match(r"^\s*\d+\s.*?(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m and "Tracing" not in line:
                hops.append(m.group(1))
    except Exception:
        pass
    return hops


def _iface_medium() -> str:
    """Medium koneksi lokal: Wi-Fi / Ethernet / USB / VPN / Virtual."""
    try:
        from agent import config as _cfg
        name = (_cfg.interface_hint() or "").lower()
    except Exception:
        name = ""
    if any(k in name for k in ("wi-fi", "wifi", "wireless", "wlan")):
        return "Wi-Fi"
    if any(k in name for k in ("rndis", "usb", "tether")):
        return "USB Tethering"
    if any(k in name for k in ("tap", "tun", "vpn", "wireguard", "openvpn",
                               "zerotier", "tailscale", "ppp")):
        return "VPN"
    if any(k in name for k in ("vethernet", "vmware", "virtualbox", "hyper-v",
                               "vmnet", "docker", "wsl", "loopback")):
        return "Virtual"
    if "ethernet" in name:
        return "Kabel (Ethernet)"
    return "Tidak diketahui"


def _ip_kind(ip: str, local_subnet: str) -> str:
    """Klasifikasi kasar peran sebuah IP dalam topologi."""
    if not ip:
        return ""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.is_loopback or addr.is_link_local:
        return ""
    if not addr.is_private:
        return "Publik (ISP)"
    try:
        if addr in ipaddress.ip_network(local_subnet, strict=False):
            return "Gateway Lokal"
    except Exception:
        pass
    return "Internal/Router"


def fingerprint_upstream(force: bool = False) -> Dict:
    """Analisis multi-sinyal sumber koneksi upstream.

    Hasil di-cache 120 detik agar /api/state tetap cepat.
    """
    now = time.time()
    cached = _UPSTREAM_CACHE.get("data")
    if not force and cached and (now - _UPSTREAM_CACHE.get("at", 0)) < _UPSTREAM_TTL:
        return dict(cached)

    out: Dict = {
        "ok": False, "source_category": "unknown",
        "source_label": "Sumber Tidak Dikenal",
        "brand_model": "", "topology_path": "", "connection_medium": "",
        "confidence": 0, "signals_detected": [], "gateway_ip": "",
        "gateway_mac": "", "gateway_vendor": "", "tracert_hops": [],
    }
    try:
        from agent import scanner as _scanner
        from concurrent.futures import ThreadPoolExecutor

        gw = _scanner.detect_gateway() or ""
        if not gw:
            return out
        out["gateway_ip"] = gw
        try:
            out["gateway_mac"] = (_scanner._get_arp_cache_mac(gw) or "").upper()
        except Exception:
            pass
        if out["gateway_mac"]:
            try:
                out["gateway_vendor"] = _scanner.mac_vendor(out["gateway_mac"])
            except Exception:
                pass

        subnet = ""
        local_ip = ""
        try:
            local_ip = _scanner._local_ip()
            import ipaddress
            subnet = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
        except Exception:
            pass
        gw_prefix = ".".join(gw.split(".")[:3]) + "."
        vendor_l = (out["gateway_vendor"] or "").lower()
        mac_laa = _is_laa_mac(out["gateway_mac"])

        # ---- Probe paralel (semua dengan timeout pendek) ----
        jobs = {}
        with ThreadPoolExecutor(max_workers=10) as pool:
            for p in _UPSTREAM_PORTS:
                jobs[f"port_{p}"] = pool.submit(_probe_tcp, gw, p, 0.55)
            jobs["http80"] = pool.submit(_http_probe, gw, 80, 1.0)
            jobs["http443"] = pool.submit(_http_probe, gw, 443, 1.0)
            jobs["ssdp"] = pool.submit(_ssdp_probe, gw, 1.2)
            jobs["mdns"] = pool.submit(_mdns_probe, gw, 1.0)
            jobs["ping"] = pool.submit(_ping_ttl, gw)
            jobs["tracert"] = pool.submit(_tracert_hops, 6.5)
            results = {k: f.result() for k, f in jobs.items()}

        open_ports = {int(k.split("_")[1]) for k, v in results.items()
                      if k.startswith("port_") and v}
        http80 = results.get("http80") or {}
        http443 = results.get("http443") or {}
        ssdp = results.get("ssdp") or {}
        mdns = results.get("mdns") or {}
        ping = results.get("ping") or {}
        tracert = results.get("tracert") or []
        out["tracert_hops"] = tracert

        http_title = (http80.get("title") or http443.get("title") or "").lower()
        http_server = ((http80.get("server") or "") + " " +
                       (http443.get("server") or "")).lower()
        ssdp_text = " ".join(str(ssdp.get(k, "")) for k in
                             ("st", "server", "devicetype", "manufacturer",
                              "modelname")).lower()
        ssdp_xml = (ssdp.get("xml") or "").lower()
        mdns_text = " ".join(mdns.get("services") or []).lower()
        all_text = " ".join([http_title, http_server, ssdp_text, ssdp_xml,
                             mdns_text, vendor_l])

        signals: List[str] = []
        scores: Dict[str, int] = {}

        def sig(cat: str, text: str, weight: int = 1):
            scores[cat] = scores.get(cat, 0) + weight
            signals.append(text)

        # ---------- Sinyal per kategori ----------
        # 1. Hotspot iPhone/iOS
        if gw.startswith("172.20.10."):
            sig("ios_hotspot", "Subnet khas hotspot iPhone (172.20.10.x)", 4)
        if 62078 in open_ports:
            sig("ios_hotspot", "Port 62078 (iPhone sync) terbuka", 4)
        if "iphone" in all_text or "ios" in all_text or "apple" in vendor_l \
                or "apple" in all_text:
            sig("ios_hotspot", "Tanda tangan Apple (OUI/mDNS/HTTP)", 2)
        if mac_laa and ("apple" in vendor_l or gw.startswith("172.20.10.")):
            sig("ios_hotspot", "MAC locally-administered khas tethering iOS", 2)

        # 2. Hotspot Android
        android_subnets = ("192.168.43.", "192.168.225.", "192.168.129.")
        if gw_prefix in android_subnets or gw.startswith(android_subnets):
            sig("android_hotspot", "Subnet khas tethering Android", 4)
        if mac_laa and gw.split(".")[0] == "10":
            sig("android_hotspot", "Subnet 10.x + MAC acak khas tethering HP", 3)
        if mac_laa and vendor_l in ("", "vendor tidak diketahui") and \
                not any(s in all_text for s in ("routeros", "tp-link", "asus")):
            sig("android_hotspot", "MAC gateway acak (LAA) tanpa vendor router", 1)

        # 3. Hotspot Laptop/PC (ICS)
        if gw_prefix in ("192.168.137.", "192.168.2."):
            sig("pc_hotspot", "Subnet khas Internet Connection Sharing", 4)
        if open_ports & {139, 445}:
            sig("pc_hotspot", "Port SMB/NetBIOS (139/445) terbuka — OS desktop", 3)
        if ping.get("ttl") == 128:
            sig("pc_hotspot", "TTL 128 khas Windows", 1)

        # 4. Modem/ONT ISP
        isp_subnets = ("192.168.1.", "192.168.18.", "192.168.100.")
        if gw_prefix in isp_subnets:
            sig("ont_isp", "Subnet gateway khas modem/ONT ISP", 2)
        if any(v in vendor_l for v in _ONT_VENDORS):
            sig("ont_isp", f"Vendor OUI ONC/ISP: {out['gateway_vendor']}", 3)
        if 7547 in open_ports:
            sig("ont_isp", "Port TR-069 (7547) terbuka — CPE ISP", 4)
        if any(k in all_text for k in ("gpon", "ont", "fiberhome", "huawei",
                                       "zte", "nokia", "alcatel", "dasan",
                                       "internet connection", "wifi-ont")):
            sig("ont_isp", "Judul/banner halaman admin khas ONT ISP", 2)

        # 5. MikroTik
        if open_ports & {8728, 8729, 8291}:
            sig("mikrotik", "Port API/Winbox MikroTik terbuka", 5)
        if any(v in vendor_l for v in _MIKROTIK_VENDORS) or \
                "routeros" in all_text or "mikrotik" in all_text:
            sig("mikrotik", "Vendor/title RouterOS terdeteksi", 4)
        if "winbox" in all_text:
            sig("mikrotik", "Banner Winbox ditemukan", 3)

        # 6. Router konsumen/enterprise
        if any(v in vendor_l for v in _CONSUMER_VENDORS):
            sig("consumer_router", f"Vendor OUI router konsumen: {out['gateway_vendor']}", 3)
        consumer_hits = [k for k in ("tp-link", "asus", "router", "wireless",
                                     "openwrt", "dd-wrt", "netgear", "linksys",
                                     "d-link", "tenda", "mercury", "mercusys",
                                     "ubiquiti", "unifi", "cisco", "zyxel",
                                     "netis", "totolink", "cudy") if k in all_text]
        if consumer_hits:
            sig("consumer_router", "Judul/UPnP signature router konsumen", 2)
        if 53 in open_ports and 80 in open_ports and \
                not (open_ports & {8728, 8729, 8291, 7547, 62078}):
            sig("consumer_router", "Port DNS+Web Admin pola router rumahan", 1)

        # 7. Mesh Wi-Fi / AP / Repeater
        if any(k in ssdp_text + mdns_text + http_title for k in
               ("wlanaccesspointdevice", "wireless ap", "access point",
                "repeater", "mesh", "extender", "orbi", "deco", "eero")):
            sig("mesh_ap", "Signature Access Point/Repeater/Mesh (UPnP/mDNS)", 4)
        if any(v in vendor_l for v in _AP_VENDORS) and \
                not (open_ports & {8728, 8729, 8291, 7547}):
            sig("mesh_ap", "Vendor OUI perangkat AP/Wi-Fi", 1)
        # Multi-hop: gateway lokal di hop-1, upstream beda di hop-2
        if len(tracert) >= 2 and tracert[0] == gw and tracert[1] != gw:
            sig("mesh_ap", "Topologi multi-hop: hop-2 berbeda dari gateway", 2)

        # 8. Switch / Managed Bridge
        if any(v in vendor_l for v in _SWITCH_VENDORS) and \
                any(k in all_text for k in ("switch", "bridge", "managed",
                                            "jetdirect", "snmp")):
            sig("switch_managed", "Signature switch/bridge terkelola", 4)
        if any(v in vendor_l for v in ("cisco", "aruba", "juniper", "h3c",
                                       "avaya", "extreme")):
            sig("switch_managed", "Vendor OUI perangkat jaringan enterprise", 2)

        # 9. USB Tethering / MiFi
        if gw_prefix in ("192.168.8.", "192.168.0."):
            sig("usb_mifi", "Subnet khas MiFi (192.168.8.x/0.x)", 3)
        if "hilink" in all_text or "mobile wifi" in all_text or \
                "mifi" in all_text:
            sig("usb_mifi", "Signature Huawei HiLink / MiFi", 4)
        med_hint = _iface_medium()
        if med_hint == "USB Tethering":
            sig("usb_mifi", "Interface RNDIS/USB tethering terdeteksi", 4)
        if ping.get("ttl") == 64 and not (open_ports & {80, 443}) and \
                not (open_ports & {8728, 8729, 8291}):
            sig("usb_mifi", "TTL 64 tanpa port manajemen — perangkat mobile/USB", 1)

        # 10. VPN / VM / Container Bridge
        if any(v in vendor_l for v in _VM_VENDORS) or \
                "00:15:5d" in out["gateway_mac"].lower():
            sig("vpn_vm", "OUI MAC virtual (VMware/Hyper-V/dll)", 5)
        if med_hint in ("VPN", "Virtual"):
            sig("vpn_vm", f"Interface lokal bertipe {med_hint}", 4)

        out["connection_medium"] = med_hint if med_hint != "Tidak diketahui" else ""

        # ---- Pilih kategori terbaik ----
        if scores:
            best_cat = max(scores, key=scores.get)
            best_score = scores[best_cat]
            total = sum(scores.values())
            confidence = min(97, int(45 + 18 * best_score +
                                     10 * (best_score / max(total, 1))))
            cat_meta = {
                "ios_hotspot": ("Hotspot HP (iPhone / iOS)", " tethering"),
                "android_hotspot": ("Hotspot HP (Android)", " tethering"),
                "pc_hotspot": ("Hotspot Laptop / PC", " Internet Sharing"),
                "ont_isp": ("Modem / ONT Internet Fiber", " fiber ISP"),
                "mikrotik": ("Router MikroTik (RouterOS)", ""),
                "consumer_router": ("Router Konsumen / Enterprise", ""),
                "mesh_ap": ("Mesh Wi-Fi / Access Point", ""),
                "switch_managed": ("Switch / Managed Bridge", ""),
                "usb_mifi": ("USB Tethering / Modem USB / Pocket Wi-Fi", ""),
                "vpn_vm": ("VPN / Virtual Machine / Container", ""),
            }
            label, med_suffix = cat_meta.get(best_cat, ("Router / Gateway", ""))
            out["source_category"] = best_cat
            out["source_label"] = label
            # Medium koneksi: interface lokal + penanda tethering
            base_med = med_hint if med_hint not in ("", "Tidak diketahui") else ""
            if med_suffix.strip() == "tethering":
                out["connection_medium"] = (base_med + " • tethering HP") \
                    if base_med else "Tethering HP"
            else:
                out["connection_medium"] = base_med or "Tidak diketahui"
            out["confidence"] = confidence

            # brand/model
            brand = out["gateway_vendor"] if out["gateway_vendor"] not in (
                "", "Vendor Tidak Diketahui") else ""
            model = ""
            for src in (ssdp.get("modelname"), ssdp.get("manufacturer"),
                        http80.get("title"), http443.get("title")):
                if src:
                    model = src
                    break
            parts = [p for p in (brand, model) if p]
            out["brand_model"] = " — ".join(dict.fromkeys(parts))[:140]

            # topologi
            hops_desc = [f"{local_ip or 'Perangkat'} (PC)"]
            hops_desc.append(f"{gw} ({label})")
            for h in tracert[1:3]:
                kind = _ip_kind(h, subnet or "")
                hops_desc.append(f"{h} ({kind or 'hop'})")
            if ping.get("ext_hops") or (len(tracert) > 1):
                hops_desc.append("Internet / ISP")
            elif ping.get("ext_hops") == 0 and ping.get("ext_ttl"):
                hops_desc.append("Internet / ISP")
            out["topology_path"] = " → ".join(hops_desc)
        else:
            # Fallback: gateway standar dengan port manajemen
            out["source_category"] = "consumer_router"
            out["source_label"] = "Router / Gateway"
            out["connection_medium"] = med_hint if med_hint != "Tidak diketahui" else ""
            out["confidence"] = 35
            if tracert:
                hops_desc = [f"{local_ip or 'Perangkat'} (PC)", f"{gw} (Router/Gateway)"]
                for h in tracert[1:3]:
                    hops_desc.append(f"{h} ({_ip_kind(h, subnet or '') or 'hop'})")
                hops_desc.append("Internet / ISP")
                out["topology_path"] = " → ".join(hops_desc)
            else:
                out["topology_path"] = f"{local_ip or 'Perangkat'} → {gw} → Internet"

        out["ok"] = True
        out["signals_detected"] = signals[:10]
    except Exception as exc:
        logger.warning("Fingerprint upstream gagal: %s", exc)
        out["error"] = str(exc)

    _UPSTREAM_CACHE["at"] = now
    _UPSTREAM_CACHE["data"] = dict(out)
    return dict(out)


def upstream_cached() -> Dict:
    """Versi cache-only untuk /api/state (tidak pernah blocking >TTL)."""
    data = _UPSTREAM_CACHE.get("data")
    if data and (time.time() - _UPSTREAM_CACHE.get("at", 0)) < _UPSTREAM_TTL * 4:
        return dict(data)
    # Cache kosong/kedaluwarsa parah: fingerprint cepat tanpa tracert
    try:
        return fingerprint_upstream(force=True)
    except Exception:
        return {"ok": False, "source_label": "Sumber Tidak Diketahui",
                "confidence": 0, "signals_detected": []}


def _profile_key(gateway_ip: str, gateway_mac: str = "") -> str:
    """Kunci profil router multi-lokasi: gateway_ip + 3 oktet pertama MAC."""
    mac_part = (gateway_mac or "").upper().replace(":", "")[:6]
    return f"{gateway_ip}|{mac_part}"


def load_profile(settings: dict, gateway_ip: str = "", gateway_mac: str = "") -> Optional[Dict]:
    """Ambil profil router tersimpan untuk gateway aktif (multi-lokasi)."""
    profiles = settings.get("router_profiles") or {}
    if not isinstance(profiles, dict):
        return None
    key = _profile_key(gateway_ip, gateway_mac)
    prof = profiles.get(key)
    if prof:
        return dict(prof)
    # Fallback: profil lama (single) jika gateway cocok atau belum ada profil
    if settings.get("router_ip") == gateway_ip and gateway_ip:
        return {
            "mode": settings.get("router_mode", "standard"),
            "brand": settings.get("router_brand", "auto"),
            "url": settings.get("router_url", ""),
            "ip": settings.get("router_ip", ""),
            "port": settings.get("router_api_port", DEFAULT_API_PORT),
            "username": settings.get("router_username", ""),
            "password": settings.get("router_password", ""),
        }
    return None


def save_profile(settings: dict, gateway_ip: str, gateway_mac: str, profile: Dict) -> str:
    """Simpan/update profil router untuk lokasi gateway ini."""
    profiles = settings.setdefault("router_profiles", {})
    if not isinstance(profiles, dict):
        profiles = {}
        settings["router_profiles"] = profiles
    key = _profile_key(gateway_ip, gateway_mac)
    profiles[key] = dict(profile)
    return key


def active_gateway(settings: dict) -> Tuple[str, str]:
    """(gateway_ip, gateway_mac) dari scan terakhir / deteksi live."""
    gw_ip = ""
    gw_mac = ""
    try:
        from agent import scanner as _scanner
        gw_ip = _scanner.detect_gateway() or ""
        if gw_ip:
            gw_mac = (_scanner._get_arp_cache_mac(gw_ip) or "").upper()
    except Exception:
        pass
    if not gw_ip:
        gw_ip = (settings.get("router_ip") or "").strip()
    return gw_ip, gw_mac


# ---------------------------------------------------------------------
# Sesi router terverifikasi (wajib untuk blokir/unblokir — anti-lockout)
# ---------------------------------------------------------------------
_SESSION_TTL = 30 * 60  # sesi verifikasi berlaku 30 menit
_router_session: Dict = {"verified": False, "mode": "", "brand": "",
                         "gateway_ip": "", "gateway_mac": "",
                         "identity": "", "verified_at": 0.0}


def session_status(settings: dict) -> Dict:
    """Status sesi router terverifikasi untuk guard blokir."""
    gw_ip, gw_mac = active_gateway(settings)
    sess = dict(_router_session)
    fresh = (time.time() - sess.get("verified_at", 0)) < _SESSION_TTL
    sess["verified"] = bool(sess.get("verified") and fresh)
    sess["gateway_ip"] = gw_ip
    sess["gateway_mac"] = gw_mac
    sess["active_mode"] = settings.get("router_mode", "standard")
    return sess


def verify_session(settings: dict) -> Dict:
    """Verifikasi login nyata ke router sesuai mode aktif.

    - mikrotik: uji login API RouterOS sungguhan.
    - universal: tidak ada API publik — verifikasi = kredensial/alamat
      admin tersimpan + gateway terdeteksi (panduan manual tetap jalan).
    """
    gw_ip, gw_mac = active_gateway(settings)
    mode = settings.get("router_mode", "standard")
    result: Dict = {"ok": False, "mode": mode, "gateway_ip": gw_ip,
                    "gateway_mac": gw_mac, "identity": "", "message": ""}

    if mode == "mikrotik":
        res = test_connection(settings)
        if not res.get("ok"):
            result["message"] = res.get("message", "Login RouterOS gagal.")
            _router_session.update({"verified": False, "verified_at": 0})
            return result
        _router_session.update({
            "verified": True, "mode": "mikrotik",
            "brand": "mikrotik",
            "gateway_ip": gw_ip, "gateway_mac": gw_mac,
            "identity": res.get("identity", ""),
            "verified_at": time.time(),
        })
        result.update({"ok": True, "identity": res.get("identity", ""),
                       "message": res.get("message", "Sesi terverifikasi.")})
        return result

    # Mode universal: tidak ada API — anggap terverifikasi bila ada
    # URL/IP admin yang bisa dibuka (user tetap harus login manual).
    admin_ip = (settings.get("router_ip") or gw_ip or "").strip()
    if not admin_ip:
        result["message"] = "Gateway tidak terdeteksi — periksa koneksi LAN."
        _router_session.update({"verified": False, "verified_at": 0})
        return result
    result.update({
        "ok": True,
        "identity": f"{ROUTER_BRANDS.get(settings.get('router_brand','auto'), 'Router')} @ {admin_ip}",
        "message": (
            "Sesi router universal aktif. Blokir dilakukan manual via "
            "halaman admin router (panduan per-brand tersedia)."
        ),
    })
    _router_session.update({
        "verified": True, "mode": "universal",
        "brand": settings.get("router_brand", "auto"),
        "gateway_ip": gw_ip, "gateway_mac": gw_mac,
        "identity": result["identity"],
        "verified_at": time.time(),
    })
    return result


def block_allowed(settings: dict, target_ip: str) -> Tuple[bool, str]:
    """Guard anti-lockout: boleh blokir hanya via sesi router terverifikasi.

    Return (allowed, alasan_ditolak).
    """
    sess = session_status(settings)
    if not sess.get("verified"):
        return False, (
            "Fitur blokir terkunci: silakan masuk dan hubungkan ke Router "
            "terlebih dahulu di Pengaturan Router."
        )
    # Larang keras memblokir host sendiri atau gateway
    protected = set()
    try:
        from agent import scanner as _scanner
        protected.add(_scanner._local_ip())
        protected.add(_scanner.detect_gateway() or "")
    except Exception:
        pass
    protected.add((settings.get("router_ip") or "").strip())
    protected.discard("")
    if target_ip in protected:
        return False, (
            f"Tidak dapat memblokir {target_ip}: alamat ini adalah host "
            "monitor atau gateway router (anti-lockout)."
        )
    return True, ""


def universal_block_guide(settings: dict, ip: str, mac: str = "") -> Dict:
    """Panduan blokir manual untuk Mode Universal (tanpa API router)."""
    gw_ip, _ = active_gateway(settings)
    admin_ip = (settings.get("router_ip") or gw_ip or "").strip() or "<ip-router>"
    brand = settings.get("router_brand", "auto")
    steps = _BRAND_BLOCK_GUIDE.get(brand, _BRAND_BLOCK_GUIDE["auto"]).format(ip=admin_ip)
    mac_line = f"MAC target: <code>{mac}</code> — " if mac else ""
    return {
        "ok": True,
        "mode": "universal_manual",
        "ip": ip,
        "mac": mac,
        "router_url": (settings.get("router_url") or f"http://{admin_ip}"),
        "message": (
            f"Mode Universal tidak memiliki API blokir otomatis.\n\n"
            f"{mac_line}Langkah:\n1. Buka {settings.get('router_url') or f'http://{admin_ip}'}\n"
            f"2. {steps}\n"
            "3. Simpan perubahan, lalu verifikasi perangkat kehilangan koneksi."
        ),
    }


# ---------------------------------------------------------------------
# Encoding protokol RouterOS API
# ---------------------------------------------------------------------
def _encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return ((0x8000 | n) >> 8).to_bytes(1, "big") + ((0x8000 | n) & 0xFF).to_bytes(1, "big")
    if n < 0x200000:
        v = 0xC00000 | n
        return v.to_bytes(3, "big")
    v = 0xE0000000 | n
    return v.to_bytes(4, "big")


def _encode_word(word: str) -> bytes:
    data = word.encode("utf-8")
    return _encode_length(len(data)) + data


def _encode_sentence(words: List[str]) -> bytes:
    return b"".join(_encode_word(w) for w in words) + b"\x00"


def _read_exact(sock_file, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock_file.read(n - len(buf))
        if not chunk:
            raise ConnectionError("Koneksi API RouterOS terputus")
        buf += chunk
    return buf


def _decode_length(sock_file) -> int:
    b1 = _read_exact(sock_file, 1)[0]
    if b1 & 0x80 == 0:
        return b1
    if b1 & 0xC0 == 0x80:
        b2 = _read_exact(sock_file, 1)[0]
        return ((b1 & 0x3F) << 8) | b2
    if b1 & 0xE0 == 0xC0:
        rest = _read_exact(sock_file, 2)
        return ((b1 & 0x1F) << 16) | (rest[0] << 8) | rest[1]
    rest = _read_exact(sock_file, 3)
    return ((b1 & 0x0F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2]


def _recv_sentence(sock_file) -> List[str]:
    """Baca satu sentence (daftar word) hingga empty word."""
    words: List[str] = []
    while True:
        length = _decode_length(sock_file)
        if length == 0:
            return words
        data = _read_exact(sock_file, length)
        words.append(data.decode("utf-8", errors="replace"))


class RouterOSClient:
    """Klien API RouterOS minimal (login + perintah dasar)."""

    def __init__(self, host: str, port: int = DEFAULT_API_PORT, timeout: float = _TIMEOUT):
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self._sock = None
        self._file = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self) -> None:
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._sock.settimeout(self.timeout)
        self._file = self._sock.makefile("rb")

    def close(self) -> None:
        try:
            if self._file:
                self._file.close()
        except Exception:
            pass
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass
        self._file = self._sock = None

    def _send(self, words: List[str]) -> None:
        self._sock.sendall(_encode_sentence(words))

    def _read_reply(self) -> List[List[str]]:
        """Baca balasan sampai !done / !trap / !fatal."""
        replies: List[List[str]] = []
        while True:
            sentence = _recv_sentence(self._file)
            if not sentence:
                continue
            tag = sentence[0]
            if tag in ("!done", "!trap", "!fatal"):
                replies.append(sentence)
                return replies
            replies.append(sentence)

    def login(self, username: str, password: str) -> Tuple[bool, str]:
        """Login ke RouterOS (mendukung API modern & legacy challenge)."""
        self._send(["/login", f"=name={username}", f"=password={password}"])
        replies = self._read_reply()

        # Cek !trap (login gagal langsung)
        for r in replies:
            if r[0] == "!trap":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Login ditolak")
                return False, msg

        # Legacy challenge-response (RouterOS < 6.43)
        for r in replies:
            if r[0] == "!ret":
                challenge = next((w.split("=", 1)[1] for w in r if w.startswith("=ret=")), "")
                if challenge:
                    try:
                        chal_bytes = bytes.fromhex(challenge)
                    except ValueError:
                        return False, "Format challenge tidak valid"
                    resp = hashlib.md5(b"\x00" + password.encode() + chal_bytes).hexdigest()
                    self._send(["/login", f"=name={username}", f"=response={resp}"])
                    replies2 = self._read_reply()
                    for r2 in replies2:
                        if r2[0] == "!trap":
                            msg = next((w.split("=", 1)[1] for w in r2 if w.startswith("=message=")), "Login ditolak")
                            return False, msg
                    return True, "Login berhasil (legacy)"

        return True, "Login berhasil"

    def run(self, words: List[str]) -> Tuple[bool, List[List[str]], str]:
        """Kirim perintah API; return (ok, replies, error_message)."""
        self._send(words)
        replies = self._read_reply()
        for r in replies:
            if r[0] == "!trap":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Perintah gagal")
                return False, replies, msg
            if r[0] == "!fatal":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Kesalahan fatal API")
                return False, replies, msg
        return True, replies, ""


# ---------------------------------------------------------------------
# Fungsi tingkat tinggi (dipakai backend)
# ---------------------------------------------------------------------
def _credentials(settings: dict) -> Tuple[str, int, str, str]:
    return (
        settings.get("router_ip", "").strip(),
        int(settings.get("router_api_port") or DEFAULT_API_PORT),
        settings.get("router_username", "").strip(),
        settings.get("router_password", ""),
    )


def mikrotik_configured(settings: dict) -> bool:
    """True jika mode MikroTik aktif dan kredensial lengkap."""
    return (
        settings.get("router_mode") == "mikrotik"
        and bool(settings.get("router_ip", "").strip())
        and bool(settings.get("router_username", "").strip())
        and bool(settings.get("router_password", ""))
    )


def test_connection(settings: dict) -> dict:
    """Uji koneksi & login ke RouterOS. Return dict ok/message."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Lengkapi IP Router, Username, dan Password MikroTik."}
    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}
            # Verifikasi identitas router
            ok2, replies, err = client.run(["/system/identity/print"])
            identity = ""
            if ok2:
                for r in replies:
                    for w in r:
                        if w.startswith("=name="):
                            identity = w.split("=", 1)[1]
            return {
                "ok": True,
                "message": f"Koneksi berhasil! Router: {identity or host}",
                "identity": identity,
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Tes koneksi MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def _find_block_rules(client: RouterOSClient, ip: str, mac: str = "") -> List[str]:
    """Kumpulkan .id semua rule firewall 'NetGuard Block' untuk ip/mac.

    Pencocokan longgar berdasarkan komentar menjamin SEMUA rule yang
    cocok dihapus saat unblock (termasuk varian lama tanpa MAC).
    """
    rule_ids: List[str] = []
    for comment in (
        f"NetGuard Block {ip}" + (f" ({mac})" if mac else ""),
        f"NetGuard Block {ip}",
    ):
        ok, replies, _ = client.run(["/ip/firewall/filter/print", f"?comment={comment}"])
        if not ok:
            continue
        for r in replies:
            rid = next((w.split("=", 1)[1] for w in r if w.startswith("=.id=")), "")
            if rid and rid not in rule_ids:
                rule_ids.append(rid)
    return rule_ids


def _verify_block_rule(client: RouterOSClient, ip: str, mac: str = "",
                       wait: float = 2.0) -> bool:
    """Verifikasi pasca-blok: pastikan rule firewall benar-benar aktif.

    Poll selama `wait` detik (interval 0.5s) — RouterOS kadang butuh
    sesaat untuk mengaktifkan rule baru.
    """
    import time as _time

    deadline = _time.time() + wait
    while True:
        if _find_block_rules(client, ip, mac):
            return True
        if _time.time() >= deadline:
            return False
        _time.sleep(0.5)


def block_device(settings: dict, ip: str, mac: str = "") -> dict:
    """Tambahkan firewall drop rule untuk IP+MAC perangkat via RouterOS API."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Kredensial MikroTik belum lengkap."}
    if not ip:
        return {"ok": False, "message": "IP perangkat tidak diketahui."}

    comment = f"NetGuard Block {ip}" + (f" ({mac})" if mac else "")
    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}

            # Cek apakah rule sudah ada (anti-duplikat)
            if _find_block_rules(client, ip, mac):
                return {"ok": True, "message": f"Perangkat {ip} sudah diblokir sebelumnya.", "already": True}

            # Hybrid match: src-address (IP) + src-mac-address (MAC) —
            # rule hanya menjatuhkan paket yang cocok keduanya.
            rule_words = [
                "/ip/firewall/filter/add",
                "=chain=forward",
                f"=src-address={ip}",
                "=action=drop",
                f"=comment={comment}",
            ]
            if mac:
                rule_words.append(f"=src-mac-address={mac}")

            ok_add, _replies, err = client.run(rule_words)
            if not ok_add:
                return {"ok": False, "message": f"Gagal menambah rule blokir: {err}"}

            # Verifikasi 2 detik pasca-tambah rule
            if not _verify_block_rule(client, ip, mac, wait=2.0):
                return {
                    "ok": False,
                    "message": f"Rule blokir untuk {ip} tidak terverifikasi aktif di router.",
                }
            return {
                "ok": True,
                "message": f"Perangkat {ip} berhasil diblokir di router MikroTik (rule firewall drop aktif, terverifikasi).",
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke router {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Block device via MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def unblock_device(settings: dict, ip: str, mac: str = "") -> dict:
    """Hapus firewall drop rule 'NetGuard Block <ip>' via RouterOS API."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Kredensial MikroTik belum lengkap."}
    if not ip:
        return {"ok": False, "message": "IP perangkat tidak diketahui."}

    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}

            # Hapus SEMUA rule yang cocok (MAC+IP / IP saja / varian lama)
            rule_ids = _find_block_rules(client, ip, mac)

            if not rule_ids:
                return {"ok": True, "already": True,
                        "message": f"Tidak ada rule blokir aktif untuk {ip}."}

            for rid in rule_ids:
                ok_del, _r, err = client.run(["/ip/firewall/filter/remove", f"=.id={rid}"])
                if not ok_del:
                    return {"ok": False,
                            "message": f"Gagal menghapus rule {rid}: {err}"}
            return {
                "ok": True,
                "message": f"Blokir untuk {ip} dibuka — rule firewall dihapus dari MikroTik.",
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke router {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Unblock device via MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def unblock_hint(settings: dict) -> str:
    """Petunjuk membuka blokir manual via API (untuk masa depan)."""
    return "Blokir dibuat via rule firewall 'chain=forward action=drop'. Hapus rule dengan comment 'NetGuard Block <ip>' di /ip firewall filter."
