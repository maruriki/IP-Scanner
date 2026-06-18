import os
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

from constants import MAC_VENDERS


def _subprocess_kwargs():
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kwargs


def get_mac_address(ip):
    try:
        if os.name == "nt":
            output = subprocess.check_output(["arp", "-a", ip], text=True, **_subprocess_kwargs())
            for line in output.splitlines():
                if ip in line:
                    return line.split()[1].replace("-", ":").upper()
        else:
            output = subprocess.check_output(["arp", "-n", ip], text=True, **_subprocess_kwargs())
            for line in output.splitlines():
                if ip in line:
                    return line.split()[2]
    except Exception:
        pass
    return None


def _mdns_ptr_query(ip):
    """mDNS マルチキャストで PTR レコードを問い合わせてホスト名を返す。"""
    parts = ip.split(".")
    ptr_name = ".".join(reversed(parts)) + ".in-addr.arpa"

    def encode_name(name):
        buf = b""
        for label in name.rstrip(".").split("."):
            enc = label.encode()
            buf += bytes([len(enc)]) + enc
        return buf + b"\x00"

    def decode_name(data, offset):
        labels = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            elif (length & 0xC0) == 0xC0:
                ptr = ((length & 0x3F) << 8) | data[offset + 1]
                suffix, _ = decode_name(data, ptr)
                if suffix:
                    labels.append(suffix)
                offset += 2
                break
            else:
                offset += 1
                labels.append(
                    data[offset : offset + length].decode("utf-8", errors="replace")
                )
                offset += length
        return ".".join(labels), offset

    query = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    query += encode_name(ptr_name)
    query += struct.pack("!HH", 12, 0x8001)  # PTR + QU ビット

    def parse_response(data):
        qdcount, ancount, _, arcount = struct.unpack("!HHHH", data[4:12])
        total = ancount + arcount
        if total == 0:
            return None
        offset = 12
        for _ in range(qdcount):
            while offset < len(data):
                length = data[offset]
                if length == 0:
                    offset += 1
                    break
                elif (length & 0xC0) == 0xC0:
                    offset += 2
                    break
                else:
                    offset += length + 1
            offset += 4
        for _ in range(total):
            _, offset = decode_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype = struct.unpack("!H", data[offset : offset + 2])[0]
            rdlen = struct.unpack("!H", data[offset + 8 : offset + 10])[0]
            offset += 10
            if rtype == 12:  # PTR
                hostname, _ = decode_name(data, offset)
                return hostname.removesuffix(".local")
            offset += rdlen
        return None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    try:
        for _ in range(3):  # 最大3回リトライ
            sock.sendto(query, (ip, 5353))
            try:
                result = parse_response(sock.recvfrom(4096)[0])
                if result:
                    return result
            except socket.timeout:
                pass
        # フォールバック：マルチキャスト
        sock.sendto(query, ("224.0.0.251", 5353))
        try:
            return parse_response(sock.recvfrom(4096)[0])
        except socket.timeout:
            return None
    except Exception:
        return None
    finally:
        sock.close()


def _resolve_hostname(ip):
    # ping -a は Windows の名前解決スタック (mDNS含む) を使う
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["ping", "-a", "-n", "1", "-w", "500", ip],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
                **_subprocess_kwargs(),
            )
            for line in out.splitlines():
                if f"[{ip}]" in line:
                    before = line.split(f"[{ip}]")[0].strip()
                    words = before.split()
                    if words and words[-1] != ip:
                        return words[-1]
        except Exception:
            pass

    # mDNS PTR クエリ（直接マルチキャスト）
    hostname = _mdns_ptr_query(ip)
    if hostname:
        return hostname

    # DNS 逆引き
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    # NetBIOS（Windows デバイス向け）
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["nbtstat", "-A", ip],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
                **_subprocess_kwargs(),
            )
            for line in out.splitlines():
                if "<00>" in line and "UNIQUE" in line:
                    return line.split()[0].strip()
        except Exception:
            pass

    return ""


def check_ip(args):
    ip, mac_venders, raspi_only = args
    try:
        result = subprocess.run(
            ["ping", "-n" if os.name == "nt" else "-c", "1", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            **_subprocess_kwargs(),
        )
        output = result.stdout
        reachable = "TTL=" in output if os.name == "nt" else result.returncode == 0
        if reachable:
            mac = get_mac_address(ip)
            if raspi_only:
                if mac and any(mac.upper().startswith(v.upper()) for v in mac_venders):
                    return (ip, mac)
            else:
                return (ip, mac or "")
    except Exception:
        pass
    return None


def get_local_network():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        prefix = ip.rsplit(".", 1)[0]
        return f"{prefix}.1", f"{prefix}.254"
    except Exception:
        return "192.168.1.1", "192.168.1.254"


def serach_raspi(ip_start, ip_end, mac_venders, processes=32):
    rs = list(map(int, ip_start.split(".")))
    re = list(map(int, ip_end.split(".")))
    targets = [
        (f"{rs[0]}.{rs[1]}.{i}.{j}", mac_venders)
        for i in range(rs[2], re[2] + 1)
        for j in range(rs[3], re[3] + 1)
    ]
    with ThreadPoolExecutor(max_workers=processes) as ex:
        results = list(ex.map(check_ip, targets))
    return [r for r in results if r is not None]
