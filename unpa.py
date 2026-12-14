#!/usr/bin/env python3
"""UNPA NetHound - privileged and unprivileged network traffic analyzer.

Version: 0.6.2.1
"""
import socket
import struct
import time
import sys
import argparse
import signal
from collections import defaultdict, deque
import subprocess
import re
import os
import math
import random
import threading
import platform
import ipaddress
import select
import termios
import tty
import atexit
import io
import contextlib
import shutil
import textwrap
try:
    import psutil
except ImportError:
    psutil = None

# Detect operating system
IS_MACOS = platform.system() == 'Darwin'
IS_LINUX = platform.system() == 'Linux'
ANSI_ESCAPE_RE = re.compile(r'\x1b\[[0-9;]*m')
APP_VERSION = "0.6.2.1"

def parse_ip_or_cidr(value):
    try:
        if '/' in value:
            return ipaddress.ip_network(value, strict=False)
        ip = ipaddress.ip_address(value)
        suffix = 32 if ip.version == 4 else 128
        return ipaddress.ip_network(f"{ip}/{suffix}", strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"Invalid IP or CIDR range: '{value}'. Use values like 208.10.10.11 or 207.10.0.0/16"
        )

def parse_ip_cidr_or_domain(value):
    try:
        return (parse_ip_or_cidr(value),)
    except argparse.ArgumentTypeError:
        pass

    domain = value.rstrip('.')
    if not re.fullmatch(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+", domain):
        raise argparse.ArgumentTypeError(
            f"Invalid include target: '{value}'. Use IP, CIDR, or a valid domain like google.com."
        )

    try:
        addr_info = socket.getaddrinfo(domain, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise argparse.ArgumentTypeError(
            f"Invalid include target: '{value}'. Use IP, CIDR, or a resolvable domain (e.g. google.com)."
        )

    networks = []
    seen = set()
    for info in addr_info:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_str in seen:
            continue
        seen.add(ip_str)
        suffix = 32 if ip_obj.version == 4 else 128
        networks.append(ipaddress.ip_network(f"{ip_obj}/{suffix}", strict=False))

    if not networks:
        raise argparse.ArgumentTypeError(
            f"Could not resolve '{value}' to a valid IP address."
        )
    return tuple(networks)

def format_mac(mac_bytes):
    return ':'.join(f'{b:02x}' for b in mac_bytes)

def parse_ethernet(packet):
    eth_length = 14
    if len(packet) < eth_length:
        return None, None, None, None
    eth_header = packet[:eth_length]
    eth = struct.unpack('!6s6sH', eth_header)
    dest_mac = format_mac(eth_header[0:6])
    src_mac = format_mac(eth_header[6:12])
    eth_protocol = socket.ntohs(eth[2])
    return eth_protocol, src_mac, dest_mac, packet[eth_length:]

ETH_PROTO_IPV4 = socket.ntohs(0x0800)
ETH_PROTO_IPV6 = socket.ntohs(0x86DD)

def parse_ip(packet):
    if len(packet) < 20:
        return None, None, None, None, None
    iph = struct.unpack('!BBHHHBBH4s4s', packet[:20])
    version_ihl = iph[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0xF
    iph_length = ihl * 4
    total_length = iph[2]
    protocol = iph[6]
    src_addr = socket.inet_ntoa(iph[8])
    dst_addr = socket.inet_ntoa(iph[9])
    return protocol, src_addr, dst_addr, packet[iph_length:], total_length

def parse_ipv6(packet):
    if len(packet) < 40:
        return None, None, None, None, None
    version = packet[0] >> 4
    if version != 6:
        return None, None, None, None, None

    payload_length = struct.unpack('!H', packet[4:6])[0]
    next_header = packet[6]
    src_addr = socket.inet_ntop(socket.AF_INET6, packet[8:24])
    dst_addr = socket.inet_ntop(socket.AF_INET6, packet[24:40])

    offset = 40
    ext_headers = {0, 43, 44, 50, 51, 60, 135, 139, 140}
    while next_header in ext_headers:
        if next_header in (0, 43, 60, 135, 139, 140):
            if offset + 2 > len(packet):
                return None, None, None, None, None
            next_header, ext_len = packet[offset], packet[offset + 1]
            header_len = (ext_len + 1) * 8
        elif next_header == 44:
            if offset + 8 > len(packet):
                return None, None, None, None, None
            next_header = packet[offset]
            header_len = 8
        elif next_header == 51:
            if offset + 2 > len(packet):
                return None, None, None, None, None
            next_header, ext_len = packet[offset], packet[offset + 1]
            header_len = (ext_len + 2) * 4
        else:
            break

        if header_len <= 0 or offset + header_len > len(packet):
            return None, None, None, None, None
        offset += header_len

    total_length = 40 + payload_length
    return next_header, src_addr, dst_addr, packet[offset:], total_length

def parse_tcp(packet):
    if len(packet) < 20:
        return None, None
    tcph = struct.unpack('!HHLLBBHHH', packet[:20])
    return tcph[0], tcph[1]

def parse_udp(packet):
    if len(packet) < 8:
        return None, None
    udph = struct.unpack('!HHHH', packet[:8])
    return udph[0], udph[1]

def parse_dns(packet):
    try:
        if len(packet) < 12:
            return None
        dns_data = packet[8:]
        if len(dns_data) < 12:
            return None
        transaction_id = struct.unpack('!H', dns_data[0:2])[0]
        flags = struct.unpack('!H', dns_data[2:4])[0]
        is_response = (flags & 0x8000) != 0
        question_count = struct.unpack('!H', dns_data[4:6])[0]
        answer_count = struct.unpack('!H', dns_data[6:8])[0]
        # The name reader returns bytes consumed, not an absolute position.
        query_name, consumed = extract_dns_name(dns_data, 12)
        offset = 12 + consumed
        if offset + 4 <= len(dns_data):
            query_type, query_class = struct.unpack('!HH', dns_data[offset:offset+4])
            answers = []
            if is_response and answer_count > 0:
                current_offset = offset + 4
                for _ in range(answer_count):
                    if current_offset + 12 > len(dns_data):
                        break
                    if (dns_data[current_offset] & 0xC0) == 0xC0:
                        current_offset += 2
                    else:
                        _, name_length = extract_dns_name(dns_data, current_offset)
                        current_offset += name_length
                    if current_offset + 10 > len(dns_data):
                        break
                    ans_type, ans_class, ttl, rdlength = struct.unpack(
                        '!HHIH', dns_data[current_offset:current_offset+10]
                    )
                    current_offset += 10
                    if ans_type == 1 and rdlength == 4 and current_offset + rdlength <= len(dns_data):
                        ip_bytes = dns_data[current_offset:current_offset+4]
                        ip_address = socket.inet_ntoa(ip_bytes)
                        answers.append(ip_address)
                    current_offset += rdlength
            return {
                'id': transaction_id,
                'is_response': is_response,
                'query': query_name,
                'answers': answers
            }
    except Exception as e:
        pass
    return None

def extract_dns_name(data, offset):
    name_parts = []
    original_offset = offset
    while True:
        if offset >= len(data):
            return '.'.join(name_parts), offset - original_offset
        length = data[offset]
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                return '.'.join(name_parts), offset - original_offset
            pointer = ((length & 0x3F) << 8) | data[offset+1]
            return '.'.join(name_parts), offset + 2 - original_offset
        if length == 0:
            break
        offset += 1
        if offset + length > len(data):
            break
        label = data[offset:offset+length]
        # DNS labels are untrusted terminal data, including in the detail pane.
        name_parts.append(''.join(chr(b) if 33 <= b <= 126 else '?' for b in label))
        offset += length
    return '.'.join(name_parts), offset + 1 - original_offset

LOCALHOST_NETWORK = ipaddress.ip_network('127.0.0.0/24')
EXCLUDED_LAN_NETWORKS = (
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('172.0.0.0/8'),
    ipaddress.ip_network('10.0.0.0/8'),
)

def _is_localhost_addr(addr):
    if not addr:
        return False
    if addr.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(addr) in LOCALHOST_NETWORK
    except ValueError:
        return False

def _is_excluded_lan_addr(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in network for network in EXCLUDED_LAN_NETWORKS)

def is_local_traffic(src_addr, dst_addr):
    return _is_localhost_addr(src_addr) and _is_localhost_addr(dst_addr)

def is_lan_traffic(src_addr, dst_addr):
    return _is_excluded_lan_addr(src_addr) and _is_excluded_lan_addr(dst_addr)

def is_excluded_extra_addr(addr):
    if not args.exclude_extra:
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in network for network in args.exclude_extra)

def is_included_only_addr(addr):
    if not args.include_only:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in network for network in args.include_only)

def is_include_only_traffic(src_addr, dst_addr):
    return is_included_only_addr(src_addr) or is_included_only_addr(dst_addr)

def is_port_53_traffic(proto, transport_packet):
    if proto == 6:
        src_port, dst_port = parse_tcp(transport_packet)
    elif proto == 17:
        src_port, dst_port = parse_udp(transport_packet)
    else:
        return False
    if src_port is None or dst_port is None:
        return False
    return src_port == 53 or dst_port == 53

def visible_text_len(text):
    return len(ANSI_ESCAPE_RE.sub('', text))

def pad_visible(text, width):
    return text + (' ' * max(0, width - visible_text_len(text)))

def truncate_visible(text, width):
    plain = ANSI_ESCAPE_RE.sub('', text)
    if len(plain) <= width:
        return plain
    if width <= 1:
        return plain[:width]
    return plain[:width - 1] + "…"

def fit_visible(text, width):
    if visible_text_len(text) <= width:
        return pad_visible(text, width)
    return pad_visible(truncate_visible(text, width), width)

def gradient_ansi_text(text, start_code=29, end_code=114):
    if not text:
        return text
    steps = max(1, len(text) - 1)
    pieces = []
    for i, ch in enumerate(text):
        color_code = round(start_code + (end_code - start_code) * (i / steps))
        pieces.append(f"\033[38;5;{color_code}m{ch}")
    pieces.append(Colors.RESET)
    return ''.join(pieces)

def format_bytes(num_bytes):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if num_bytes < 1024.0 or unit == 'GB':
            if unit == 'B':
                return f"{num_bytes:6.0f} {unit}"
            return f"{num_bytes:6.2f} {unit}"
        num_bytes /= 1024.0

class Colors:
    RESET = "\033[0m"
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[38;5;151m"
    BLUE = "\033[34m"
    MAGENTA = "\033[38;5;140m"
    LIGHT_PURPLE = "\033[38;5;183m"
    CYAN = "\033[97m"
    WHITE = "\033[37m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"
    BG_BLACK = "\033[40m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"
    BG_WHITE = "\033[47m"
    BG_DARK_GRAY = "\033[100m"
    GREY = "\033[90m"
    MOSS_GREEN = "\033[38;5;71m"
    SOFT_OLIVE = "\033[38;5;108m"
    HEADER_MOSS = "\033[38;5;65m"
    SPEED_SUNSET = "\033[38;5;215m"

def get_visual_char(kbps):
    if kbps == 0:
        return "·"
    elif kbps < 5:
        return "⣀"
    elif kbps < 400:
        if kbps > 200:
            return Colors.BOLD + "⣤" + Colors.RESET
        return "⣤"
    elif kbps < 1200:
        if kbps > 800:
            return Colors.BOLD + "⣶" + Colors.RESET
        return "⣶"
    elif kbps < 1800:
        if kbps > 1500:
            return Colors.BOLD + "⣾" + Colors.RESET
        return "⣿"
    elif kbps < 7800:
        if kbps > 6000:
            return Colors.BOLD + "⣾" + Colors.RESET
        return "┋"
    elif kbps < 7900:
        return Colors.BOLD + "⣿" + Colors.RESET
    else:
        return "┋"

def get_visual_color(kbps):
    if kbps == 0:
        return Colors.GREY
    elif kbps < 5:
        return Colors.WHITE
    elif kbps < 400:
        return Colors.WHITE
    elif kbps < 1200:
        if kbps < 900:
            return Colors.WHITE + Colors.BOLD
        elif kbps < 1050:
            return random.choice([Colors.WHITE + Colors.BOLD, Colors.RED])
        else:
            return Colors.RED
    elif kbps < 1800:
        return Colors.RED + Colors.BOLD
    elif kbps < 7800:
        if kbps < 3000:
            return Colors.RED + Colors.BOLD
        elif kbps < 5000:
            return random.choice([Colors.RED + Colors.BOLD, Colors.WHITE])
        else:
            return Colors.WHITE
    elif kbps < 7900:
        return Colors.WHITE + Colors.BOLD
    else:
        return Colors.WHITE + Colors.BOLD

def get_unpriv_visual_char(pps):
    if pps == 0:
        return "·"
    elif pps < 1:
        return "⣀"
    elif pps < 10:
        if pps > 5:
            return Colors.BOLD + "⣤" + Colors.RESET
        return "⣤"
    elif pps < 20:
        if pps > 15:
            return Colors.BOLD + "⣶" + Colors.RESET
        return "⣶"
    elif pps < 50:
        if pps > 30:
            return Colors.BOLD + "⣾" + Colors.RESET
        return "⣿"
    elif pps < 100:
        if pps > 70:
            return Colors.BOLD + "⣾" + Colors.RESET
        return "┋"
    elif pps < 200:
        return Colors.BOLD + "⣿" + Colors.RESET
    return "┋"

def get_unpriv_visual_color(pps):
    if pps == 0:
        return Colors.GREY
    elif pps < 1:
        return Colors.WHITE
    elif pps < 10:
        return Colors.WHITE
    elif pps < 20:
        if pps < 15:
            return Colors.WHITE + Colors.BOLD
        return random.choice([Colors.WHITE + Colors.BOLD, Colors.RED])
    elif pps < 50:
        return Colors.RED + Colors.BOLD
    elif pps < 100:
        if pps < 70:
            return Colors.RED + Colors.BOLD
        if pps < 85:
            return random.choice([Colors.RED + Colors.BOLD, Colors.WHITE])
        return Colors.WHITE
    return Colors.WHITE + Colors.BOLD

def get_protocol_color(proto):
    if proto == 'TCP':
        return Colors.BLUE
    elif proto == 'UDP':
        return Colors.GREEN
    elif proto in ('ICMP', 'ICMPv6'):
        return Colors.YELLOW
    elif proto.startswith('IP'):
        return Colors.MAGENTA
    else:
        return Colors.WHITE

class SocketProcessMapper:
    def __init__(self):
        self.socket_to_process = {}
        self.last_refresh = 0
        self.refresh_interval = 5

    def refresh(self):
        current_time = time.time()
        if current_time - self.last_refresh < self.refresh_interval:
            return
        self.last_refresh = current_time
        self.socket_to_process = {}
        
        if IS_LINUX:
            self._refresh_linux()
        elif IS_MACOS:
            self._refresh_macos()

    def _refresh_linux(self):
        try:
            net_files = (
                ('/proc/net/tcp', 'tcp'),
                ('/proc/net/udp', 'udp'),
                ('/proc/net/tcp6', 'tcp'),
                ('/proc/net/udp6', 'udp'),
            )
            for proc_path, proto in net_files:
                if not os.path.exists(proc_path):
                    continue
                with open(proc_path, 'r') as f:
                    lines = f.readlines()[1:]
                    for line in lines:
                        parts = line.strip().split()
                        if len(parts) < 10:
                            continue
                        local = parts[1]
                        remote = parts[2]
                        uid = int(parts[7])
                        inode = parts[9]
                        local_ip, local_port = self._hex_to_ip_port(local)
                        remote_ip, remote_port = self._hex_to_ip_port(remote)
                        self.socket_to_process[inode] = {
                            'local': (local_ip, local_port),
                            'remote': (remote_ip, remote_port),
                            'uid': uid,
                            'proto': proto,
                            'pid': None,
                            'process': None
                        }
            for pid in os.listdir('/proc'):
                if not pid.isdigit():
                    continue
                try:
                    fd_dir = f'/proc/{pid}/fd'
                    for fd in os.listdir(fd_dir):
                        try:
                            link = os.readlink(f'{fd_dir}/{fd}')
                            if 'socket' in link:
                                match = re.search(r'socket:\[(\d+)\]', link)
                                if match:
                                    inode = match.group(1)
                                    if inode in self.socket_to_process:
                                        with open(f'/proc/{pid}/comm', 'r') as f:
                                            process_name = f.read().strip()
                                        self.socket_to_process[inode]['pid'] = pid
                                        self.socket_to_process[inode]['process'] = process_name
                        except (FileNotFoundError, PermissionError):
                            pass
                except (FileNotFoundError, PermissionError):
                    pass
        except Exception as e:
            pass  # Gracefully skip on error

    def _refresh_macos(self):
        """Use lsof to map sockets to processes on macOS"""
        try:
            # Run lsof to get network connections
            # -i: internet connections, -n: no hostname resolution, -P: no port names
            output = subprocess.check_output(
                ['lsof', '-i', '-n', '-P'],
                stderr=subprocess.DEVNULL,
                timeout=5
            ).decode('utf-8')
            
            for line in output.split('\n')[1:]:  # Skip header
                if not line.strip():
                    continue
                try:
                    parts = line.split()
                    if len(parts) < 9:
                        continue
                    
                    process_name = parts[0]
                    pid = parts[1]
                    proto = parts[7].lower() if len(parts) > 7 else ''
                    
                    if 'TCP' in proto.upper():
                        proto = 'tcp'
                    elif 'UDP' in proto.upper():
                        proto = 'udp'
                    else:
                        continue
                    
                    # Parse connection info (format: host:port->host:port or host:port)
                    connection_info = parts[8] if len(parts) > 8 else ''
                    
                    # Handle different formats
                    if '->' in connection_info:
                        local, remote = connection_info.split('->')
                    else:
                        local = connection_info
                        remote = '*:*'
                    
                    # Parse local address
                    if ':' in local:
                        local_parts = local.rsplit(':', 1)
                        local_ip = local_parts[0].replace('[', '').replace(']', '')
                        local_port = int(local_parts[1]) if local_parts[1].isdigit() else 0
                    else:
                        continue
                    
                    # Parse remote address
                    if ':' in remote and remote != '*:*':
                        remote_parts = remote.rsplit(':', 1)
                        remote_ip = remote_parts[0].replace('[', '').replace(']', '')
                        remote_port = int(remote_parts[1]) if remote_parts[1].isdigit() else 0
                    else:
                        remote_ip = '0.0.0.0'
                        remote_port = 0
                    
                    # Create a unique key for this socket
                    socket_key = f"{proto}:{local_ip}:{local_port}:{remote_ip}:{remote_port}"
                    
                    self.socket_to_process[socket_key] = {
                        'local': (local_ip, local_port),
                        'remote': (remote_ip, remote_port),
                        'proto': proto,
                        'pid': pid,
                        'process': process_name
                    }
                    
                    # Also add a key for listening sockets
                    listening_key = f"{proto}:{local_ip}:{local_port}"
                    self.socket_to_process[listening_key] = {
                        'local': (local_ip, local_port),
                        'remote': ('0.0.0.0', 0),
                        'proto': proto,
                        'pid': pid,
                        'process': process_name
                    }
                    
                except (IndexError, ValueError) as e:
                    continue  # Skip malformed lines
                    
        except subprocess.TimeoutExpired:
            pass  # Gracefully skip on timeout
        except subprocess.CalledProcessError:
            pass  # Gracefully skip if lsof fails
        except FileNotFoundError:
            pass  # lsof not available
        except Exception as e:
            pass  # Gracefully skip on any other error

    def _hex_to_ip_port(self, hex_str):
        ip_hex, port_hex = hex_str.split(':')
        if len(ip_hex) == 8:
            ip_parts = [int(ip_hex[i:i+2], 16) for i in range(6, -2, -2)]
            ip = '.'.join(map(str, ip_parts))
        elif len(ip_hex) == 32:
            ip_bytes = bytes.fromhex(ip_hex)
            ip = socket.inet_ntop(socket.AF_INET6, ip_bytes)
        else:
            ip = '0.0.0.0'
        port = int(port_hex, 16)
        return ip, port

    def get_process_info(self, proto, src_ip, src_port, dst_ip, dst_port):
        self.refresh()
        proto_str = 'tcp' if proto == 6 else 'udp' if proto == 17 else str(proto)
        if proto_str not in ('tcp', 'udp'):
            return None
        
        if IS_MACOS:
            # Try exact match first
            key1 = f"{proto_str}:{src_ip}:{src_port}:{dst_ip}:{dst_port}"
            key2 = f"{proto_str}:{dst_ip}:{dst_port}:{src_ip}:{src_port}"
            
            if key1 in self.socket_to_process:
                return {'process': self.socket_to_process[key1]['process']}
            if key2 in self.socket_to_process:
                return {'process': self.socket_to_process[key2]['process']}
            
            # Try listening socket match
            key3 = f"{proto_str}:{src_ip}:{src_port}"
            key4 = f"{proto_str}:{dst_ip}:{dst_port}"
            
            if key3 in self.socket_to_process:
                return {'process': self.socket_to_process[key3]['process']}
            if key4 in self.socket_to_process:
                return {'process': self.socket_to_process[key4]['process']}
            
            return None
        else:
            # Linux logic
            for socket_info in self.socket_to_process.values():
                if socket_info['proto'] != proto_str:
                    continue
                local_ip, local_port = socket_info['local']
                remote_ip, remote_port = socket_info['remote']
                if ((local_ip == src_ip and local_port == src_port and
                     remote_ip == dst_ip and remote_port == dst_port) or
                    (local_ip == dst_ip and local_port == dst_port and
                     remote_ip == src_ip and remote_port == src_port)):
                    return {'process': socket_info['process']}
                if local_ip in ('0.0.0.0', '::') and local_port == src_port:
                    return {'process': socket_info['process']}
            return None

class DnsTracker:
    def __init__(self, max_entries=20):
        self.max_entries = max_entries
        self.queries = {}
        self.recent_dns = deque(maxlen=max_entries)
        self.ip_to_name = {}
        self._lock = threading.Lock()

    def add_resolved_record(self, query, answers, timestamp=None):
        if not query or not answers:
            return
        clean_query = query.rstrip('.')
        clean_answers = [str(ans) for ans in answers if ans]
        if not clean_query or not clean_answers:
            return
        with self._lock:
            self.recent_dns.appendleft({
                'query': clean_query,
                'answers': clean_answers,
                'time': timestamp if timestamp is not None else time.time()
            })
            for ans in clean_answers:
                try:
                    ipaddress.ip_address(ans)
                except ValueError:
                    continue
                self.ip_to_name[ans] = clean_query

    def add_dns_packet(self, src_ip, src_port, dst_ip, dst_port, dns_data):
        if not dns_data:
            return
        with self._lock:
            if not dns_data['is_response']:
                self.queries[dns_data['id']] = {
                    'query': dns_data['query'],
                    'time': time.time(),
                    'client': src_ip
                }
            else:
                query_info = self.queries.get(dns_data['id'])
                if query_info and query_info['client'] == dst_ip:
                    self.recent_dns.appendleft({
                        'query': query_info['query'],
                        'answers': dns_data['answers'],
                        'time': time.time()
                    })
                    for ip in dns_data['answers']:
                        self.ip_to_name[ip] = query_info['query']
                    del self.queries[dns_data['id']]
                elif dns_data['query'] and dns_data['answers']:
                    self.recent_dns.appendleft({
                        'query': dns_data['query'],
                        'answers': dns_data['answers'],
                        'time': time.time()
                    })
                    for ip in dns_data['answers']:
                        self.ip_to_name[ip] = dns_data['query']

    def get_recent_queries(self, count=5):
        with self._lock:
            return list(self.recent_dns)[:count]


def extract_tls_sni(transport_packet):
    """Extract SNI hostname from a TLS ClientHello. Returns hostname or None.

    Handles TLS record layer (type 0x16 = handshake), ClientHello (type 0x01),
    and SNI extension (type 0x00). Works for both TLS 1.2 and 1.3 ClientHellos.
    transport_packet is the TCP segment (header + payload); the TCP data offset
    is read from the header and the TLS record is parsed from the payload.
    """
    if not transport_packet or len(transport_packet) < 20:
        return None
    # TCP header is at least 20 bytes; data offset (upper 4 bits of byte 12) gives header length
    tcp_hdr_len = (transport_packet[12] >> 4) * 4
    if tcp_hdr_len < 20 or len(transport_packet) < tcp_hdr_len + 5:
        return None
    tls_data = transport_packet[tcp_hdr_len:]
    # TLS record: content_type (1) + version (2) + length (2) + payload
    if tls_data[0] != 0x16:  # 0x16 = Handshake
        return None
    # Handshake message: type (1) + length (3)
    if tls_data[5] != 0x01:  # 0x01 = ClientHello
        return None
    # ClientHello: client_version (2) + random (32) + session_id + cipher_suites + compression + extensions
    offset = 5 + 4 + 2 + 32  # skip handshake header + client_version + random
    # session_id: uint8 length + data
    if offset >= len(tls_data):
        return None
    session_id_len = tls_data[offset]
    offset += 1 + session_id_len
    # cipher_suites: uint16 length + data
    if offset + 2 > len(tls_data):
        return None
    cipher_suites_len = (tls_data[offset] << 8) | tls_data[offset + 1]
    offset += 2 + cipher_suites_len
    # compression_methods: uint8 length + data
    if offset >= len(tls_data):
        return None
    comp_methods_len = tls_data[offset]
    offset += 1 + comp_methods_len
    # extensions: uint16 length + data
    if offset + 2 > len(tls_data):
        return None
    extensions_end = offset + 2 + ((tls_data[offset] << 8) | tls_data[offset + 1])
    offset += 2
    # Scan extensions for SNI (type 0x00)
    while offset + 4 <= extensions_end and offset + 4 <= len(tls_data):
        ext_type = (tls_data[offset] << 8) | tls_data[offset + 1]
        ext_len = (tls_data[offset + 2] << 8) | tls_data[offset + 3]
        offset += 4
        if ext_type == 0x00:  # SNI
            # server_name list: uint16 list_length + entries (uint8 type, uint16 length, uint8[] name)
            # Skip the list_length (2 bytes), then read the first entry
            offset += 2
            if offset + 3 > len(tls_data):
                return None
            # entry: type (1) + length (2) + hostname
            entry_type = tls_data[offset]
            hostname_len = (tls_data[offset + 1] << 8) | tls_data[offset + 2]
            offset += 3
            if offset + hostname_len > len(tls_data):
                return None
            hostname = tls_data[offset:offset + hostname_len].decode('ascii', errors='ignore')
            return hostname if hostname else None
        offset += ext_len
    return None

class DnsView:
    """Presentation state only. Browsing freezes a copy of the bounded reply list."""

    def __init__(self):
        self.focused = False
        self.expanded = False
        self.snapshot = None
        self.cursor = 0
        self.reverse = False

    def entries(self, tracker):
        rows = self.snapshot if self.snapshot is not None else tracker.get_recent_queries(tracker.max_entries)
        if self.reverse:
            return rows
        return [row for row in rows if not row['query'].lower().rstrip('.').endswith(
            ('.in-addr.arpa', '.ip6.arpa'))]

    def handle(self, key, tracker):
        if key == 'd':
            self.focused = not self.focused
            self.snapshot = None
            self.cursor = 0
        elif key == '-':
            self.expanded = not self.expanded
        elif key == 'r':
            self.reverse = not self.reverse
            self.cursor = 0
        elif self.focused and key in ('j', 'k', 'p'):
            if key == 'p' and self.snapshot is not None:
                self.snapshot = None
                self.cursor = 0
            else:
                if self.snapshot is None:
                    self.snapshot = tracker.get_recent_queries(tracker.max_entries)
                self.cursor += {'j': 1, 'k': -1, 'p': 0}[key]
                self.cursor = max(0, min(self.cursor, len(self.entries(tracker)) - 1))
        else:
            return False
        return True

    def render(self, tracker, width, height):
        rows = self.entries(tracker)
        state = 'HOLD' if self.snapshot is not None else 'LIVE'
        color = Colors.SPEED_SUNSET if self.snapshot is not None else Colors.MOSS_GREEN
        ptr = 'reverse on' if self.reverse else 'reverse off'
        title = f"DNS  {state}  {len(rows)} {'reply' if len(rows) == 1 else 'replies'}  ·  {ptr}"
        lines = [f"{Colors.BOLD}{color}{title}{Colors.RESET}"]
        if not rows:
            lines.append("Waiting for DNS replies" if self.snapshot is None else "Empty snapshot · p resume")
            return lines[:height]

        detail = []
        if self.focused and height >= 6:
            row = rows[self.cursor]
            detail = textwrap.wrap(row['query'], width) + textwrap.wrap(
                ', '.join(row['answers']) or 'No IPv4 answer recorded', width)
            limit = min(height // 2, height - 4)
            if len(detail) > limit:
                detail = detail[:limit - 1] + ['… more answers or name text']
            detail.insert(0, f"{Colors.HEADER_MOSS}── Reply {self.cursor+1}/{len(rows)} {Colors.RESET}")
        show_time = width >= 48
        prefix = '  ' if self.focused else ''
        time_label = 'TIME     ' if show_time else ''
        name_width = max(5, width - len(prefix + time_label) - 21)
        if height >= 3:
            lines.append(f"{Colors.GREY}{prefix}{time_label}{'NAME':<{name_width}}  IPv4 ANSWER{Colors.RESET}")
        capacity = max(1, height - len(lines) - len(detail))
        start = max(0, self.cursor - capacity + 1)
        for i, row in enumerate(rows[start:start + capacity], start):
            answers = row['answers']
            answer = answers[0] if answers else '—'
            if len(answers) > 1:
                answer += f" +{len(answers)-1}"
            stamp = time.strftime('%H:%M:%S ', time.localtime(row['time'])) if show_time else ''
            selected = self.focused and i == self.cursor
            name = truncate_visible(row['query'], name_width)
            marker = '› ' if selected else prefix
            ink = Colors.SPEED_SUNSET if selected else Colors.CYAN
            lines.append(f"{ink}{marker}{stamp}{name:<{name_width}}  {Colors.YELLOW}{answer}{Colors.RESET}")
        return (lines + detail)[:height]


class ConnectionTracker:
    def __init__(self, unprivileged_mode=False, privileged_poll=False):
        self.unprivileged_mode = unprivileged_mode
        self.privileged_poll = privileged_poll
        self.connections = defaultdict(lambda: [0, 0, None])
        self.start_time = time.time()
        self.process_mapper = SocketProcessMapper()
        self.dns_tracker = DnsTracker()
        self.bytes_snapshot = {}
        self.last_report_time = time.time()
        self.current_bandwidths = {}
        self.bandwidth_history = defaultdict(list)
        self.connections_seen = set()
        self.total_bytes_snapshot = 0
        self.total_packets_snapshot = 0
        self.current_total_bw = 0
        self.current_total_packets_per_sec = 0
        self.peak_total_bw = 0
        self.idle_toggle = defaultdict(int)
        self.hosts_cache = {}
        self.ip_cache = {}
        self.reverse_dns_enabled = bool(getattr(args, 'reverse_dns', False))
        self.dns_view = DnsView()
        self.show_help = False
        self.group_override = False
        self.truncation_enabled = True
        self.last_unpriv_poll_time = time.time()
        self.unpriv_prev_io = defaultdict(lambda: (0, 0))
        self.unpriv_monitor_interface = self._resolve_unprivileged_interface() if unprivileged_mode else None
        self.unpriv_monitor_addrs = self._get_interface_addresses(self.unpriv_monitor_interface)
        # Packet counts in unprivileged mode come from interface packet deltas.
        # psutil.Process().io_counters() reports disk I/O, not network I/O, so it must not be used here.
        self.unpriv_has_io_counters = False
        self.unpriv_prev_net_io = self._snapshot_unprivileged_net_io() if self.unprivileged_mode else None
        self.load_hosts()
        if args.resolve:
            self.resolver_thread = threading.Thread(target=self._resolver_thread, daemon=True)
            self.resolver_thread.start()

    def _check_io_counters_support(self):
        try:
            psutil.Process().io_counters()
            return True
        except (AttributeError, NotImplementedError):
            return False

    def _resolve_unprivileged_interface(self):
        if not self.unprivileged_mode:
            return None
        if getattr(args, 'interface', None):
            return args.interface

        iface_stats = psutil.net_if_stats()
        iface_addrs = psutil.net_if_addrs()
        best_iface = None
        best_packets = -1
        fallback_iface = None
        for iface, stats in iface_stats.items():
            if iface == 'lo' or not getattr(stats, 'isup', False):
                continue
            if fallback_iface is None:
                fallback_iface = iface
            addrs = iface_addrs.get(iface, [])
            for addr in addrs:
                if addr.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                try:
                    ip_obj = ipaddress.ip_address(addr.address.split('%', 1)[0])
                except ValueError:
                    continue
                if not ip_obj.is_loopback and not ip_obj.is_link_local and not ip_obj.is_unspecified:
                    if not IS_MACOS:
                        return iface
                    # Pick the routable interface with the most traffic so VPN
                    # tunnels (utun) don't shadow the physical NIC on macOS.
                    try:
                        io = psutil.net_io_counters(pernic=True).get(iface)
                        packets = (io.packets_sent + io.packets_recv) if io else 0
                    except Exception:
                        packets = 0
                    if packets > best_packets:
                        best_packets = packets
                        best_iface = iface
                    break
        return best_iface or fallback_iface

    def _get_interface_addresses(self, interface):
        addresses = set()
        if not interface:
            return addresses
        for addr in psutil.net_if_addrs().get(interface, []):
            if addr.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            try:
                ip_obj = ipaddress.ip_address(addr.address.split('%', 1)[0])
            except ValueError:
                continue
            addresses.add(ip_obj)
        return addresses

    def _snapshot_unprivileged_net_io(self):
        if not self.unprivileged_mode:
            return None
        if self.unpriv_monitor_interface:
            pernic = psutil.net_io_counters(pernic=True)
            if pernic:
                return pernic.get(self.unpriv_monitor_interface)
        return psutil.net_io_counters()

    def _connection_matches_monitor_interface(self, src_addr, dst_addr):
        if not self.unpriv_monitor_addrs:
            return True
        for addr_text in (src_addr, dst_addr):
            try:
                ip_obj = ipaddress.ip_address(addr_text.split('%', 1)[0])
            except ValueError:
                continue
            if ip_obj in self.unpriv_monitor_addrs:
                return True
        return False

    def _unprivileged_socket_packet_weight(self, conn, src_addr, src_port, dst_addr, dst_port, proto, current_packets=0):
        weight = 1.0

        if proto == 6:  # TCP
            weight *= 1.15
            if conn.status == psutil.CONN_ESTABLISHED:
                weight *= 1.15
            else:
                weight *= 0.85
        elif proto == 17:  # UDP
            weight *= 0.95
        else:
            weight *= 0.75

        ports = {src_port, dst_port}
        if 53 in ports:  # DNS tends to be chatty and packet-heavy.
            weight *= 1.8
        elif 123 in ports:  # NTP
            weight *= 1.35
        elif 67 in ports or 68 in ports:  # DHCP / BOOTP
            weight *= 1.25
        elif 5353 in ports:  # mDNS
            weight *= 1.3
        elif proto == 17 and 443 in ports:  # QUIC / HTTP3
            weight *= 1.1
        elif min(ports) < 1024:
            weight *= 1.08

        try:
            src_ip = ipaddress.ip_address(src_addr.split('%', 1)[0])
            dst_ip = ipaddress.ip_address(dst_addr.split('%', 1)[0])
            if src_ip.is_private != dst_ip.is_private:
                weight *= 1.12
            elif src_ip.is_private and dst_ip.is_private:
                weight *= 0.98
        except ValueError:
            pass

        if current_packets > 0:
            weight *= 1.0 + min(math.log1p(current_packets) / 8.0, 0.65)

        return max(weight, 0.05)

    def _format_total_metric(self, value):
        if self.unprivileged_mode:
            return f"{int(value):,} pkts"
        return format_bytes(value)

    def _format_rate_metric(self, value):
        if self.unprivileged_mode:
            return f"{value:,.1f} packets per second"
        return f"{format_bytes(value)}/s"

    def _format_socket_rate_field(self, value):
        # Keep unprivileged per-socket PPS width stable so the history graph does not shift.
        if self.unprivileged_mode:
            return f"{value:>5.1f} pps"
        return self._format_rate_metric(value)

    def _protocol_display(self, proto):
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, f"IP{proto}")
        proto_color = get_protocol_color(proto_name)
        # Fixed width keeps row alignment stable even for longer labels like ICMPv6.
        return proto_name, proto_color, f"{proto_name:<6}"

    def _format_duration(self, duration_seconds):
        if duration_seconds > 3600:
            total_minutes = math.ceil(duration_seconds / 60)
            hours, minutes = divmod(total_minutes, 60)
            return f"{hours}h {minutes}m"
        if duration_seconds > 600:
            minutes = int(duration_seconds // 60)
            seconds = int(duration_seconds % 60)
            return f"{minutes}m {seconds}s"
        return f"{duration_seconds:.1f} seconds"

    def _format_unpriv_packet_cell(self, value):
        # Keep packet-count column compact in unprivileged mode.
        return f"{int(value):,} pkts"[:11].ljust(11)

    def _metric_color_scale_value(self, value):
        if self.unprivileged_mode:
            return value
        return (value * 8) / 1000

    def _poll_unprivileged(self):
        now = time.time()
        time_delta = now - self.last_unpriv_poll_time
        if time_delta < 0.1:
            return

        try:
            conns = [(conn, conn.pid) for conn in psutil.net_connections(kind='inet')]
        except (psutil.AccessDenied, PermissionError):
            conns = []
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    for conn in proc.net_connections(kind='inet'):
                        conns.append((conn, proc.info.get('pid')))
                except (psutil.NoSuchProcess, psutil.AccessDenied, PermissionError, AttributeError):
                    continue

        proc_keys = defaultdict(list)
        all_keys = []
        weighted_keys = []
        total_weight = 0.0
        for conn, conn_pid in conns:
            if not conn.laddr or not conn.raddr:
                continue
            if conn.type == socket.SOCK_STREAM:
                if conn.status != psutil.CONN_ESTABLISHED:
                    continue
                proto = 6
            elif conn.type == socket.SOCK_DGRAM:
                proto = 17
            else:
                continue

            src_addr, src_port = conn.laddr
            dst_addr, dst_port = conn.raddr
            is_port_53 = src_port == 53 or dst_port == 53
            if args.no_local and is_local_traffic(src_addr, dst_addr):
                continue
            if args.exclude_lan and (args.no_dns_bypass or not is_port_53) and is_lan_traffic(src_addr, dst_addr):
                continue
            if args.exclude_extra and (is_excluded_extra_addr(src_addr) or is_excluded_extra_addr(dst_addr)):
                continue
            if args.include_only and not is_include_only_traffic(src_addr, dst_addr):
                continue
            if not self._connection_matches_monitor_interface(src_addr, dst_addr):
                continue

            if f"{src_addr}:{src_port}" < f"{dst_addr}:{dst_port}":
                key = (proto, src_addr, src_port, dst_addr, dst_port)
            else:
                key = (proto, dst_addr, dst_port, src_addr, src_port)

            # Ensure connection appears in reports even without PID attribution.
            stats = self.connections[key]
            all_keys.append(key)
            weight = self._unprivileged_socket_packet_weight(
                conn, src_addr, src_port, dst_addr, dst_port, proto, current_packets=stats[1]
            )
            weighted_keys.append((key, weight))
            total_weight += weight
            unattributed_label = '(other user)' if self.privileged_poll else 'Unknown'
            pid = conn_pid
            if pid:
                proc_keys[pid].append(key)
                if self.connections[key][2] is None or self.connections[key][2].get('process') == unattributed_label:
                    try:
                        pname = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, PermissionError):
                        pname = None
                    if pname:
                        self.connections[key][2] = {'process': pname}
                    elif self.connections[key][2] is None:
                        self.connections[key][2] = {'process': unattributed_label}
            elif self.connections[key][2] is None:
                self.connections[key][2] = {'process': unattributed_label}

        net_io = self._snapshot_unprivileged_net_io()
        if net_io is not None and self.unpriv_prev_net_io is not None:
            delta = (net_io.packets_sent - self.unpriv_prev_net_io.packets_sent) + (
                net_io.packets_recv - self.unpriv_prev_net_io.packets_recv
            )
            if delta < 0:
                delta = 0
            if weighted_keys and delta > 0:
                if total_weight <= 0:
                    total_weight = float(len(weighted_keys))
                assigned = 0.0
                for idx, (key, weight) in enumerate(weighted_keys):
                    if idx == len(weighted_keys) - 1:
                        packet_share = delta - assigned
                    else:
                        packet_share = delta * (weight / total_weight)
                        assigned += packet_share
                    self.connections[key][0] += packet_share
                    self.connections[key][1] += packet_share
            self.unpriv_prev_net_io = net_io

        self.last_unpriv_poll_time = now

    def poll(self):
        if self.unprivileged_mode:
            self._poll_unprivileged()

    def _merge_history_display(self, keys):
        width = 18
        merged_speeds = [0.0] * width
        for key in keys:
            history = self.bandwidth_history.get(key, [])
            speeds = [entry[2] for entry in history[-width:]]
            pad = width - len(speeds)
            for idx, speed in enumerate(speeds):
                merged_speeds[pad + idx] += speed

        merged_history = []
        for speed in merged_speeds:
            scaled = self._metric_color_scale_value(speed)
            if scaled == 0:
                merged_history.append((" ", get_unpriv_visual_color(scaled) if self.unprivileged_mode else get_visual_color(scaled), speed))
            else:
                if self.unprivileged_mode:
                    merged_history.append((get_unpriv_visual_char(scaled), get_unpriv_visual_color(scaled), speed))
                else:
                    merged_history.append((get_visual_char(scaled), get_visual_color(scaled), speed))

        return ''.join((color + char + Colors.RESET if color else char) for char, color, _ in merged_history)

    def _build_display_connections(self, filtered_connections):
        display_connections = list(filtered_connections)
        display_current_bandwidths = {}
        display_histories = {}

        if not args.merge_highport_sockets:
            for conn, _ in display_connections:
                display_current_bandwidths[conn] = self.current_bandwidths.get(conn, 0)
                display_histories[conn] = self.get_colored_bandwidth_history(conn)
            return display_connections, display_current_bandwidths, display_histories

        indexed = list(enumerate(display_connections))
        consumed = set()
        merged_output = []

        def process_name_of(stats):
            info = stats[2]
            if info and info.get('process'):
                return info['process']
            return None

        def merge_cluster(item_ids, varied_side):
            members = [display_connections[item_id] for item_id in item_ids]
            base_conn, base_stats = members[0]
            proto, src_ip, src_port, dst_ip, dst_port = base_conn
            label = f"[{len(members)}]highports"
            if varied_side == 'src':
                merged_conn = (proto, src_ip, label, dst_ip, dst_port)
            else:
                merged_conn = (proto, src_ip, src_port, dst_ip, label)

            total_metric = sum(stats[0] for _, stats in members)
            total_packets = sum(stats[1] for _, stats in members)
            process_info = base_stats[2]
            merged_stats = [total_metric, total_packets, process_info]
            merged_output.append((merged_conn, merged_stats))
            display_current_bandwidths[merged_conn] = sum(self.current_bandwidths.get(conn, 0) for conn, _ in members)
            display_histories[merged_conn] = self._merge_history_display([conn for conn, _ in members])
            consumed.update(item_ids)

        # Pass 1: merge high source-port variants to the same destination endpoint & port.
        src_groups = defaultdict(list)
        for idx, (conn, stats) in indexed:
            proto, src_ip, src_port, dst_ip, dst_port = conn
            if idx in consumed or proto not in (6, 17) or not isinstance(src_port, int):
                continue
            if src_port < 32768:
                continue
            src_groups[(proto, src_ip, dst_ip, dst_port, process_name_of(stats))].append(idx)

        for _, item_ids in src_groups.items():
            if len(item_ids) >= 2:
                merge_cluster(item_ids, 'src')

        # Pass 2: merge high destination-port variants among remaining entries.
        dst_groups = defaultdict(list)
        for idx, (conn, stats) in indexed:
            if idx in consumed:
                continue
            proto, src_ip, src_port, dst_ip, dst_port = conn
            if proto not in (6, 17) or not isinstance(dst_port, int):
                continue
            if dst_port < 32768:
                continue
            dst_groups[(proto, src_ip, src_port, dst_ip, process_name_of(stats))].append(idx)

        for _, item_ids in dst_groups.items():
            if len(item_ids) >= 2:
                merge_cluster(item_ids, 'dst')

        # Keep all non-merged entries unchanged.
        for idx, (conn, stats) in indexed:
            if idx in consumed:
                continue
            merged_output.append((conn, stats))
            display_current_bandwidths[conn] = self.current_bandwidths.get(conn, 0)
            display_histories[conn] = self.get_colored_bandwidth_history(conn)

        return merged_output, display_current_bandwidths, display_histories

    def load_hosts(self):
        try:
            with open('/etc/hosts', 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = line.split()
                        ip = parts[0]
                        if len(parts) > 1:
                            self.hosts_cache[ip] = parts[1]
        except Exception as e:
            pass  # Gracefully skip

    def _format_endpoint(self, ip, endpoint_width):
        if args.resolve:
            return self.get_hostname(ip)[-endpoint_width:]
        if self.dns_view.reverse:
            name = self.dns_tracker.ip_to_name.get(ip)
            if name:
                return name[-endpoint_width:]
        return ip[:endpoint_width]

    def get_hostname(self, ip):
        if ip in self.hosts_cache:
            return self.hosts_cache[ip]

        if ip in self.dns_tracker.ip_to_name:
            return self.dns_tracker.ip_to_name[ip]

        if not self.reverse_dns_enabled:
            return ip

        if ip in self.ip_cache:
            cached = self.ip_cache[ip]
            return cached if cached != ip else ip

        try:
            name = socket.gethostbyaddr(ip)[0]
            self.ip_cache[ip] = name
            return name
        except Exception:
            try:
                resolved = self._resolve_fallback(ip)
                if resolved != ip:
                    self.ip_cache[ip] = resolved
                    return resolved
            except Exception:
                pass
            self.ip_cache[ip] = ip
            return ip

    def _resolve_fallback(self, ip):
        try:
            output = subprocess.check_output(['dig', '-x', ip], timeout=10).decode('utf-8')
            ptr_match = re.search(
                r';; ANSWER SECTION:\n[ \t]*\S+[ \t]+\d+[ \t]+IN[ \t]+PTR[ \t]+(\S+)',
                output,
                re.MULTILINE
            )
            if ptr_match:
                return ptr_match.group(1).rstrip('.')
            soa_match = re.search(
                r';; AUTHORITY SECTION:\n[ \t]*\S+[ \t]+\d+[ \t]+IN[ \t]+SOA[ \t]+(\S+)',
                output,
                re.MULTILINE
            )
            if soa_match:
                return soa_match.group(1).rstrip('.')
            whois_output = subprocess.check_output(['whois', ip], timeout=10).decode('utf-8')
            netname_match = re.search(r'netname:\s*(\S+)', whois_output, re.IGNORECASE)
            orgname_match = re.search(r'org-name:\s*(.+)', whois_output, re.IGNORECASE)
            descr_match = re.search(r'descr:\s*(.+)', whois_output, re.IGNORECASE)
            if netname_match:
                return netname_match.group(1).lower().replace('-', '')
            elif orgname_match:
                return orgname_match.group(1).split()[0].lower()
            elif descr_match:
                return descr_match.group(1).split()[0].lower()
        except Exception:
            pass
        return ip

    def _resolver_thread(self):
        while True:
            if self.reverse_dns_enabled:
                unresolved = [ip for ip, name in list(self.ip_cache.items()) if name == ip]
                for ip in unresolved:
                    if not self.reverse_dns_enabled:
                        break
                    resolved = self._resolve_fallback(ip)
                    if resolved != ip:
                        self.ip_cache[ip] = resolved
            time.sleep(60)

    def add_packet(self, proto, src_ip, src_port, dst_ip, dst_port, size, packet_data=None):
        if f"{src_ip}:{src_port}" < f"{dst_ip}:{dst_port}":
            key = (proto, src_ip, src_port, dst_ip, dst_port)
        else:
            key = (proto, dst_ip, dst_port, src_ip, src_port)
        self.connections[key][0] += size
        self.connections[key][1] += 1
        if self.connections[key][2] is None:
            self.connections[key][2] = self.process_mapper.get_process_info(
                proto, src_ip, src_port, dst_ip, dst_port)
        if proto == 17 and (src_port == 53 or dst_port == 53) and packet_data:
            dns_data = parse_dns(packet_data)
            if dns_data:
                self.dns_tracker.add_dns_packet(src_ip, src_port, dst_ip, dst_port, dns_data)
        elif proto == 6 and (src_port == 443 or dst_port == 443) and packet_data:
            # Extract SNI from TLS ClientHello packets
            sni_hostname = extract_tls_sni(packet_data)
            if sni_hostname:
                # Determine which IP is the remote endpoint (server) for this connection.
                # The local IP is the one that owns the ephemeral (high) source port.
                remote_ip = dst_ip if src_port > 1024 else src_ip
                # Record the hostname-to-IP mapping so -r and get_hostname can use it
                self.dns_tracker.add_resolved_record(sni_hostname, [remote_ip])
                # Invalidate any cached IP→name for this connection so fresh SNI wins
                self.ip_cache.pop(remote_ip, None)

    def _update_bandwidth_measurements(self):
        now = time.time()
        time_delta = now - self.last_report_time
        if time_delta < 0.1:
            return
        updated_connections = set()
        self.current_bandwidths = {}
        total_current_bytes = 0
        total_current_packets = 0
        for key, stats in self.connections.items():
            current_bytes = stats[0]
            current_packets = stats[1]
            total_current_bytes += current_bytes
            total_current_packets += current_packets
            prev_bytes = self.bytes_snapshot.get(key, current_bytes)
            bytes_delta = current_bytes - prev_bytes
            self.connections_seen.add(key)
            updated_connections.add(key)
            if bytes_delta > 0:
                bw = bytes_delta / time_delta
                self.current_bandwidths[key] = bw
            else:
                self.current_bandwidths[key] = 0
            self._update_bandwidth_history(key, self.current_bandwidths[key])
            self.bytes_snapshot[key] = current_bytes
        for key in self.connections_seen - updated_connections:
            if key in self.connections:
                self._update_bandwidth_history(key, 0)
        total_bytes_delta = total_current_bytes - self.total_bytes_snapshot
        self.current_total_bw = total_bytes_delta / time_delta if total_bytes_delta > 0 else 0
        total_packets_delta = total_current_packets - self.total_packets_snapshot
        self.current_total_packets_per_sec = total_packets_delta / time_delta if total_packets_delta > 0 else 0
        self.peak_total_bw = max(self.peak_total_bw, self.current_total_bw)
        self.total_bytes_snapshot = total_current_bytes
        self.total_packets_snapshot = total_current_packets
        self.last_report_time = now

    def _update_bandwidth_history(self, connection_key, bytes_per_sec):
        history = self.bandwidth_history[connection_key]
        smoothing_threshold = 10 if self.unprivileged_mode else (100 * 1024)
        if bytes_per_sec == 0 and history and history[-1][0] != "·" and history[-1][2] > smoothing_threshold:
            prior_speed = history[-1][2]
            effective_speed = (bytes_per_sec + (prior_speed / 3)) / 2
        else:
            effective_speed = bytes_per_sec
        scaled_speed = self._metric_color_scale_value(effective_speed)
        if scaled_speed == 0:
            toggle = self.idle_toggle[connection_key]
            char = " " if toggle == 0 else " "
            self.idle_toggle[connection_key] = 1 - toggle
            color = get_unpriv_visual_color(scaled_speed) if self.unprivileged_mode else get_visual_color(scaled_speed)
        else:
            if self.unprivileged_mode:
                char = get_unpriv_visual_char(scaled_speed)
                color = get_unpriv_visual_color(scaled_speed)
            else:
                char = get_visual_char(scaled_speed)
                color = get_visual_color(scaled_speed)
        history.append((char, color, effective_speed))
        if len(history) > 18:
            history = history[-18:]
        self.bandwidth_history[connection_key] = history

    def get_colored_bandwidth_history(self, connection_key):
        history = self.bandwidth_history.get(connection_key, [])
        padding = 18 - len(history)
        padded_history = [(" ", "", 0)] * padding + history
        display = ''.join(
            (color + char + Colors.RESET if color else char)
            for char, color, _ in padded_history
        )
        return display

    def handle_key(self, key):
        if key == '?':
            self.show_help = not self.show_help
        elif self.show_help:
            self.show_help = False
        elif key == 'x':
            self.truncation_enabled = not self.truncation_enabled
        elif key == 'g':
            self.group_override = not self.group_override
        elif key == 'q':
            self.reverse_dns_enabled = not self.reverse_dns_enabled
        elif not self.unprivileged_mode:
            return self.dns_view.handle(key, self.dns_tracker)
        else:
            return False
        return True

    def print_report(self, count=20, process_filter=None, group_by_process=False, dns_count=5, line_limit=None, no_truncation=False):
        no_truncation = no_truncation and not (self.show_help or self.dns_view.focused)
        if no_truncation:
            timestamp = time.strftime("%H:%M:%S")
            print(f"\n{Colors.GREY}--- report refresh {timestamp} ---{Colors.RESET}")
        else:
            print("\033[H", end="")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self._render_report_content(count, process_filter, group_by_process, dns_count, line_limit, no_truncation)
        self._print_framed_output(
            buffer.getvalue().splitlines(),
            clip_to_terminal=not no_truncation,
            sticky_footer=not no_truncation,
        )

    def _print_framed_output(self, lines, clip_to_terminal=True, sticky_footer=True):
        if not lines:
            return
        term_size = shutil.get_terminal_size(fallback=(160, 40))
        if clip_to_terminal:
            # Keep output within viewport so each refresh stays stable and does not scroll.
            # Reserve one terminal row for the bottom footer.
            max_content_rows = max(3, term_size.lines - 3)
            if len(lines) > max_content_rows:
                hidden = len(lines) - (max_content_rows - 1)
                lines = lines[:max_content_rows - 1] + [
                    f"{Colors.SOFT_OLIVE}… clipped {hidden} lines to fit terminal height{Colors.RESET}"
                ]
        min_width = 64
        max_width = 148
        content_width = max(visible_text_len(line) for line in lines)
        content_width = max(min_width, min(max_width, content_width))
        if clip_to_terminal:
            content_width = max(1, min(content_width, term_size.columns - 5))
        border_color = Colors.GREY

        clear = '\033[K' if clip_to_terminal else ''
        print(f"{border_color}╭{'─' * (content_width + 2)}╮{Colors.RESET}{clear}")
        for line in lines:
            print(f"{border_color}│{Colors.RESET} {fit_visible(line, content_width)} {border_color}│{Colors.RESET}{clear}")
        print(f"{border_color}╰{'─' * (content_width + 2)}╯{Colors.RESET}{clear}")
        if sticky_footer:
            sys.stdout.write('\033[J')
            self._print_bottom_footer(term_size)

    def _print_bottom_footer(self, term_size):
        footer_plain = '? help  Q quit  q rev-dns  g group  x scroll'
        if self.show_help:
            footer_plain = '? close help  Q quit'
        elif self.dns_view.focused:
            footer_plain = 'd back  j/k move  p hold/live  r reverse  ? help  Q quit'
        elif not self.unprivileged_mode:
            footer_plain = 'd DNS  - expand  ' + footer_plain
        footer_width = len(footer_plain)
        if term_size.columns <= 2:
            return
        if footer_width > term_size.columns:
            footer_plain = footer_plain[:term_size.columns]
            footer_width = len(footer_plain)
        left_pad = max(0, (term_size.columns - footer_width) // 2)
        footer_colored = gradient_ansi_text(footer_plain, start_code=22, end_code=114)
        # Move to the last terminal line and draw footer without printing a new line.
        sys.stdout.write(f"\033[{term_size.lines};1H\033[2K{' ' * left_pad}{footer_colored}{Colors.RESET}")
        sys.stdout.flush()

    def _render_report_content(self, count=20, process_filter=None, group_by_process=False, dns_count=5, line_limit=None, no_truncation=False):
        term = shutil.get_terminal_size(fallback=(160, 40))
        width = max(1, min(148, term.columns - 5))
        if self.show_help:
            print(f"{Colors.BOLD}UNPA NetHound  /  Keyboard guide{Colors.RESET}")
            print("g     Group by process or show individual connections")
            print("x     Switch between fitted and scrolling output")
            print("q     Run or prevent reverse DNS queries (dig -x / PTR)")
            if not self.unprivileged_mode:
                print("d     Open DNS replies or return to traffic")
                print("-     Expand or collapse the dashboard DNS list")
                print("j/k   Browse older/newer replies in DNS view (holds list)")
                print("p     Hold DNS list or resume live updates; capture continues")
                print("r     Include or hide reverse DNS names")
                print("+N    Additional IPv4 answers · — means none recorded")
            else:
                print("Polling estimates traffic; DNS replies require packet capture.")
            print("?     Close help     Q     Quit")
            return
        if self.dns_view.focused:
            for line in self.dns_view.render(self.dns_tracker, width, max(1, term.lines - 3)):
                print(line)
            return
        group_by_process ^= self.group_override
        duration = time.time() - self.start_time
        filtered_connections = list(self.connections.items())
        if process_filter:
            filtered_connections = [
                (conn, stats) for conn, stats in filtered_connections
                if stats[2] and stats[2]['process'] and process_filter.lower() in stats[2]['process'].lower()
            ]
        display_connections, display_current_bandwidths, display_histories = self._build_display_connections(filtered_connections)
        total_bytes = sum(stats[0] for _, stats in display_connections)
        total_packets = sum(stats[1] for _, stats in display_connections)
        sorted_connections = sorted(
            display_connections,
            key=lambda x: x[1][0],
            reverse=True
        )
        lines_printed = 0
        box_width = 80
        left_inner_width = box_width - 2
        if self.unprivileged_mode:
            mode = 'POLLING · root · estimated' if self.privileged_poll else 'POLLING · estimated'
        else:
            mode = 'CAPTURE'
        layout = 'grouped' if group_by_process else 'flat'
        title = f"UNPA NetHound  /  {mode}  /  {layout}"
        centered_title = title.center(min(width, box_width) - 2)
        print(f"{Colors.BOLD}{Colors.HEADER_MOSS}{Colors.UNDERLINE} {centered_title}{Colors.RESET}")
        lines_printed += 1

        # Build left summary box rows
        left_rows = [f"{Colors.BOLD}{Colors.HEADER_MOSS}┌{'─' * (box_width - 2)}┐{Colors.RESET}"]
        platform_str = f"{Colors.WHITE}Platform: {Colors.CYAN}{platform.system()} {platform.release()}{Colors.RESET}"
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET} {pad_visible(platform_str, left_inner_width - 1)}{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}")
        duration_str = f"{Colors.WHITE}Duration: {Colors.CYAN}{self._format_duration(duration)}{Colors.RESET}"
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET} {pad_visible(duration_str, left_inner_width - 1)}{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}")
        if self.unprivileged_mode:
            total_str = (
                f" {Colors.WHITE}Cumulative Total: {Colors.MOSS_GREEN}{int(total_packets):,}{Colors.RESET}{Colors.WHITE} total packets{Colors.RESET}"
            )
        else:
            total_str = (
                f" {Colors.WHITE}Cumulative Total: {Colors.MOSS_GREEN}{self._format_total_metric(total_bytes)}{Colors.RESET} "
                f"{Colors.WHITE}in {Colors.MOSS_GREEN}{int(total_packets):,}{Colors.RESET}{Colors.WHITE} packets{Colors.RESET}"
            )
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}{pad_visible(total_str, left_inner_width)}{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}")
        current_color = get_unpriv_visual_color(self.current_total_bw) if self.unprivileged_mode else get_visual_color((self.current_total_bw * 8) / 1000)
        peak_color = get_unpriv_visual_color(self.peak_total_bw) if self.unprivileged_mode else get_visual_color((self.peak_total_bw * 8) / 1000)
        if self.unprivileged_mode:
            current_rate_value = f"{self.current_total_bw:>8,.1f}"
            rates_str = (
                f" {Colors.WHITE}Current: {current_color}{current_rate_value}{Colors.RESET}"
                f"{Colors.WHITE} packets per second{Colors.RESET}"
            )
        else:
            rates_str = f" {Colors.WHITE}Current: {current_color}{self._format_rate_metric(self.current_total_bw)}{Colors.RESET}"
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}{pad_visible(rates_str, left_inner_width)}{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}")
        conn_str = (
            f" {Colors.WHITE}Sniffed Connections: {Colors.YELLOW}{len(self.connections)}{Colors.RESET}"
            f"{Colors.WHITE}  Peak: {peak_color}{self._format_rate_metric(self.peak_total_bw)}{Colors.RESET}"
        )
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}{pad_visible(conn_str, left_inner_width)}{Colors.BOLD}{Colors.HEADER_MOSS}│{Colors.RESET}")
        left_rows.append(f"{Colors.BOLD}{Colors.HEADER_MOSS}└{'─' * (box_width - 2)}┘{Colors.RESET}")

        side_by_side = width >= box_width + 48
        if width < box_width:
            left_rows = [duration_str, total_str, rates_str, conn_str]
        right_rows = []
        if (not self.unprivileged_mode) and (dns_count > 0 or self.dns_view.expanded):
            panel_width = width - box_width - 2 if side_by_side else width
            limit = max(12, dns_count) if self.dns_view.expanded else dns_count
            room = term.lines - 7 - (0 if side_by_side else len(left_rows))
            height = limit + 2 if no_truncation else max(1, min(limit + 2, room))
            right_rows = self.dns_view.render(self.dns_tracker, panel_width, height)
        if side_by_side and right_rows:
            left_rows += [''] * max(0, len(right_rows) - len(left_rows))
            right_rows += [''] * (len(left_rows) - len(right_rows))
            header = [f"{fit_visible(left, box_width)}  {right}" for left, right in zip(left_rows, right_rows)]
        else:
            header = left_rows + right_rows
        for row in header:
            print(row)
            lines_printed += 1

        if line_limit and lines_printed >= line_limit:
            return
        if group_by_process:
            self._print_grouped_by_process(
                sorted_connections,
                display_current_bandwidths,
                display_histories,
                count,
                line_limit,
                lines_printed if line_limit else None,
                no_truncation
            )
        else:
            remaining_lines = self._print_flat_list(
                sorted_connections,
                display_current_bandwidths,
                display_histories,
                count,
                line_limit,
                lines_printed if line_limit else None
            )
            if line_limit and remaining_lines:
                lines_printed = remaining_lines

    def _process_header_text(self, process_label, packet_count):
        return (
            f"{Colors.CYAN}[{Colors.LIGHT_PURPLE}{process_label}{Colors.CYAN}] • "
            f"Total Packet Count [ {Colors.LIGHT_PURPLE}{int(packet_count):,}{Colors.CYAN} ]"
        )

    def _print_flat_list(self, sorted_connections, display_current_bandwidths, display_histories, count, line_limit=None, lines_printed=0):
        width = shutil.get_terminal_size(fallback=(160, 40)).columns - 5
        if line_limit:
            lines_printed += 1
            if lines_printed >= line_limit:
                return lines_printed
        displayed = 0
        for conn, stats in sorted_connections:
            if displayed >= count:
                break
            if line_limit and lines_printed >= line_limit:
                break
            proto, src_ip, src_port, dst_ip, dst_port = conn
            endpoint_width = 20
            total_size, packet_count, process_info = stats
            proto_name, proto_color, proto_display = self._protocol_display(proto)
            if process_info and process_info['process']:
                process_name = process_info['process']
                if len(process_name) > 15:
                    process_name = process_name[:12] + "."
                process_display = f"{Colors.LIGHT_PURPLE}{process_name:<15}{Colors.RESET}"
            else:
                process_display = f"{Colors.LIGHT_PURPLE}{'-':<15}{Colors.RESET}"
            metric_text = self._format_unpriv_packet_cell(total_size) if self.unprivileged_mode else self._format_total_metric(total_size)
            metric_pad = "  " if self.unprivileged_mode else " "
            history_sep = "" if self.unprivileged_mode else metric_pad
            bytes_display = f"{Colors.YELLOW}{metric_text:>11}{Colors.RESET}"
            current_bw = display_current_bandwidths.get(conn, 0)
            current_scale = self._metric_color_scale_value(current_bw)
            current_bw_color = get_unpriv_visual_color(current_scale) if self.unprivileged_mode else get_visual_color(current_scale)
            current_bw_display = f"{current_bw_color}{self._format_socket_rate_field(current_bw)}{Colors.RESET}"
            colored_history = display_histories.get(conn, self.get_colored_bandwidth_history(conn))
            src_display = self._format_endpoint(src_ip, endpoint_width)
            dst_display = self._format_endpoint(dst_ip, endpoint_width)
            if width < 120 and self.truncation_enabled:
                # Preserve rates on laptops instead of clipping the entire right side.
                label = process_display + ' ' if width >= 75 else ''
                cell = max(6, (width - visible_text_len(label + proto_display + current_bw_display) - 5) // 2)
                endpoints = []
                for host, port in ((src_display, src_port), (dst_display, dst_port)):
                    suffix = f":{port}" if proto in (6, 17) else ''
                    endpoints.append(fit_visible(host, cell - len(suffix)).rstrip() + suffix)
                print(f"{proto_color}{proto_display}{Colors.RESET} {label}"
                      f"{endpoints[0]:<{cell}} ↔ {endpoints[1]:<{cell}} {current_bw_display}")
            elif proto in (6, 17):
                print(f"{proto_color}{proto_display}{Colors.RESET} Src: {Colors.CYAN}{src_display:20}:{src_port:<12}{Colors.RESET} {Colors.WHITE}⥄{Colors.RESET}  "
                      f"Dst: {Colors.CYAN}{dst_display:20}:{dst_port:<12}{Colors.RESET}  "
                      f"{process_display} "
                      f"{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
            else:
                print(f"{proto_color}{proto_display}{Colors.RESET} Src: {Colors.CYAN}{src_display:20}          {Colors.RESET}  {Colors.WHITE}⥄{Colors.RESET}  "
                      f"Dst: {Colors.CYAN}{dst_display:20}          {Colors.RESET}  "
                      f"{process_display} "
                      f"{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
            displayed += 1
            if line_limit:
                lines_printed += 1
        return lines_printed if line_limit else None

    def _print_grouped_by_process(self, sorted_connections, display_current_bandwidths, display_histories, count, line_limit=None, lines_printed=0, no_truncation=False):
        header_indent = " " * 20
        process_groups = defaultdict(list)
        unknown_connections = []
        for conn, stats in sorted_connections:
            process_info = stats[2]
            if process_info and process_info['process']:
                process_groups[process_info['process']].append((conn, stats))
            else:
                unknown_connections.append((conn, stats))
        process_bytes = {
            process: sum(stats[0] for _, stats in connections)
            for process, connections in process_groups.items()
        }
        sorted_processes = sorted(process_bytes.items(), key=lambda x: x[1], reverse=True)
        if lines_printed is None:
            lines_printed = 0
        processes_shown = 0
        for process_name, total_process_bytes in sorted_processes:
            if processes_shown >= count:
                break
            process_connections = process_groups[process_name]
            packet_count = sum(stats[1] for _, stats in process_connections)
            duration = time.time() - self.start_time
            bytes_per_sec = total_process_bytes / duration if duration > 0 else 0
            current_bw = sum(display_current_bandwidths.get(conn, 0) for conn, _ in process_connections)
            bytes_scale = self._metric_color_scale_value(bytes_per_sec)
            current_scale = self._metric_color_scale_value(current_bw)
            bandwidth_color = get_unpriv_visual_color(bytes_scale) if self.unprivileged_mode else get_visual_color(bytes_scale)
            process_bw_color = get_unpriv_visual_color(current_scale) if self.unprivileged_mode else get_visual_color(current_scale)
            bytes_display = f"{bandwidth_color}{self._format_total_metric(total_process_bytes):>16}{Colors.RESET}"
            process_bw_display = f"{process_bw_color}{self._format_rate_metric(current_bw)}{Colors.RESET}"
            sorted_process_connections = sorted(process_connections, key=lambda x: x[1][0], reverse=True)
            connections_to_show = len(sorted_process_connections) if no_truncation else min(5, len(sorted_process_connections))
            if line_limit:
                remaining = line_limit - lines_printed
                if remaining <= 2:
                    break
                connections_to_show = min(connections_to_show, max(0, remaining - 2))
                if connections_to_show == 0:
                    break
            process_label = process_name
            header_text = self._process_header_text(process_label, packet_count)
            print(f"{Colors.BOLD}{header_indent}{header_text}{Colors.RESET}")
            lines_printed += 1
            for i, (conn, stats) in enumerate(sorted_process_connections):
                if i >= connections_to_show:
                    break
                proto, src_ip, src_port, dst_ip, dst_port = conn
                endpoint_width = 20
                total_size, packet_count, _ = stats
                proto_name, proto_color, proto_display = self._protocol_display(proto)
                metric_text = self._format_unpriv_packet_cell(total_size) if self.unprivileged_mode else self._format_total_metric(total_size)
                metric_pad = "  " if self.unprivileged_mode else " "
                history_sep = "" if self.unprivileged_mode else metric_pad
                bytes_display = f"{Colors.YELLOW}{metric_text:>12}{Colors.RESET}"
                current_bw = display_current_bandwidths.get(conn, 0)
                current_scale = self._metric_color_scale_value(current_bw)
                current_bw_color = get_unpriv_visual_color(current_scale) if self.unprivileged_mode else get_visual_color(current_scale)
                current_bw_display = f"{current_bw_color}{self._format_socket_rate_field(current_bw)}{Colors.RESET}"
                colored_history = display_histories.get(conn, self.get_colored_bandwidth_history(conn))
                src_display = self._format_endpoint(src_ip, endpoint_width)
                dst_display = self._format_endpoint(dst_ip, endpoint_width)
                if proto in (6, 17):
                    total_label = f"{Colors.WHITE}{'Total' if self.unprivileged_mode else 'Bytes'}:{Colors.RESET}"
                    print(f"  {proto_color}{proto_display}{Colors.RESET} {Colors.CYAN}{src_display:20}:{src_port:<12}{Colors.RESET} {Colors.WHITE}→{Colors.RESET}  "
                          f"{Colors.CYAN}{dst_display:20}:{dst_port:<12}{Colors.RESET}  "
                          f"{total_label}{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
                else:
                    total_label = f"{Colors.WHITE}{'Total' if self.unprivileged_mode else 'Bytes'}:{Colors.RESET}"
                    print(f"  {proto_color}{proto_display}{Colors.RESET} {Colors.CYAN}{src_display:20}          {Colors.RESET}  {Colors.WHITE}→{Colors.RESET}  "
                          f"{Colors.CYAN}{dst_display:20} {Colors.RESET}  "
                          f"{total_label}{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
                lines_printed += 1
            print()
            lines_printed += 1
            processes_shown += 1
        if processes_shown < count and unknown_connections and (not line_limit or lines_printed < line_limit):
            unknown_bytes = sum(stats[0] for _, stats in unknown_connections)
            unknown_packets = sum(stats[1] for _, stats in unknown_connections)
            duration = time.time() - self.start_time
            bytes_per_sec = unknown_bytes / duration if duration > 0 else 0
            current_bw = sum(display_current_bandwidths.get(conn, 0) for conn, _ in unknown_connections)
            bytes_scale = self._metric_color_scale_value(bytes_per_sec)
            current_scale = self._metric_color_scale_value(current_bw)
            bandwidth_color = get_unpriv_visual_color(bytes_scale) if self.unprivileged_mode else get_visual_color(bytes_scale)
            unknown_bw_color = get_unpriv_visual_color(current_scale) if self.unprivileged_mode else get_visual_color(current_scale)
            bytes_display = f"{bandwidth_color}{self._format_total_metric(unknown_bytes):>16}{Colors.RESET}"
            unknown_bw_display = f"{unknown_bw_color}{self._format_rate_metric(current_bw)}{Colors.RESET}"
            sorted_unknown_connections = sorted(unknown_connections, key=lambda x: x[1][0], reverse=True)
            connections_to_show = len(sorted_unknown_connections) if no_truncation else min(5, len(sorted_unknown_connections))
            if line_limit:
                remaining = line_limit - lines_printed
                if remaining <= 2:
                    return lines_printed
                connections_to_show = min(connections_to_show, max(0, remaining - 2))
                if connections_to_show == 0:
                    return lines_printed
            process_label = "Unknown Processes"
            header_text = self._process_header_text(process_label, unknown_packets)
            print(f"{Colors.BOLD}{header_indent}{header_text}{Colors.RESET}")
            lines_printed += 1
            for i, (conn, stats) in enumerate(sorted_unknown_connections):
                if i >= connections_to_show:
                    break
                proto, src_ip, src_port, dst_ip, dst_port = conn
                endpoint_width = 20
                total_size, packet_count, _ = stats
                proto_name, proto_color, proto_display = self._protocol_display(proto)
                metric_text = self._format_unpriv_packet_cell(total_size) if self.unprivileged_mode else self._format_total_metric(total_size)
                metric_pad = "  " if self.unprivileged_mode else " "
                history_sep = "" if self.unprivileged_mode else metric_pad
                bytes_display = f"{Colors.YELLOW}{metric_text:>12}{Colors.RESET}"
                current_bw = display_current_bandwidths.get(conn, 0)
                current_scale = self._metric_color_scale_value(current_bw)
                current_bw_color = get_unpriv_visual_color(current_scale) if self.unprivileged_mode else get_visual_color(current_scale)
                current_bw_display = f"{current_bw_color}{self._format_socket_rate_field(current_bw)}{Colors.RESET}"
                colored_history = display_histories.get(conn, self.get_colored_bandwidth_history(conn))
                src_display = self._format_endpoint(src_ip, endpoint_width)
                dst_display = self._format_endpoint(dst_ip, endpoint_width)
                if proto in (6, 17):
                    total_label = f"{Colors.WHITE}{'Total' if self.unprivileged_mode else 'Bytes'}:{Colors.RESET}"
                    print(f"  {proto_color}{proto_display}{Colors.RESET} {Colors.CYAN}{src_display:20}:{src_port:<12}{Colors.RESET} {Colors.WHITE}→{Colors.RESET}  "
                          f"{Colors.CYAN}{dst_display:20}:{dst_port:<12}{Colors.RESET}  "
                          f"{total_label}{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
                else:
                    total_label = f"{Colors.WHITE}{'Total' if self.unprivileged_mode else 'Bytes'}:{Colors.RESET}"
                    print(f"  {proto_color}{proto_display}{Colors.RESET} {Colors.CYAN}{src_display:20}          {Colors.RESET}  {Colors.WHITE}→{Colors.RESET}  "
                          f"{Colors.CYAN}{dst_display:20}          {Colors.RESET}  "
                          f"{total_label}{metric_pad}{bytes_display}{metric_pad}{current_bw_display}{history_sep}{colored_history}")
                lines_printed += 1
            print()
            lines_printed += 1
        return lines_printed


def enable_keyboard_shortcuts():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    fd = sys.stdin.fileno()
    try:
        original_mode = termios.tcgetattr(fd)
        tty.setcbreak(fd)
    except Exception:
        return False

    def restore_terminal_mode():
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, original_mode)
        except Exception:
            pass

    atexit.register(restore_terminal_mode)

    return True


def main():
    global args

    parser = argparse.ArgumentParser(
        prog='unpa',
        description='UNPA NetHound · terminal traffic monitor for Linux and macOS.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Startup behavior:\n"
            "  no arguments      -> runs with: -t 1 -n -e -g -r\n"
            "  -o only           -> runs with: -t 1 -n -g\n"
            "  -o with other args-> -o is ignored; provided args are used as-is\n"
            "                       (--poll preserves no-arg and -o defaults)\n"
            "\n"
            "Examples:\n"
            "  unpa\n"
            "  unpa -o\n"
            "  unpa -ee 208.10.10.11 -ee 207.10.0.0/16\n"
            "  unpa -ii 134.0.0.0/8\n"
            "  unpa -ii google.com\n"
            "\n"
            "Runtime shortcuts:\n"
            "  ? help   Q quit   q rev-dns   g group by process   x scrolling output\n"
            "  Capture: d DNS view   - expand panel   r reverse names\n"
            "  DNS view: j/k older/newer   p hold/resume\n"
        ),
    )
    parser.add_argument('--poll', action='store_true',
                        help='Use psutil socket polling instead of packet capture (e.g. under sudo on macOS without tcpdump).')
    parser.add_argument('-n', '--no-local', action='store_true',
                        help='Exclude localhost-only traffic (localhost and 127.0.0.0/24).')
    parser.add_argument('-t', '--time', type=int, default=10,
                        help='Seconds between report refreshes (parser default: 10).')
    parser.add_argument('-c', '--count', type=int, default=20,
                        help='Maximum number of connections/process groups to display (default: 20).')
    parser.add_argument('-p', '--process', type=str,
                        help='Show only connections for process names matching this substring.')
    parser.add_argument('-g', '--group', action='store_true',
                        help='Group output by process name instead of a flat connection list.')
    parser.add_argument('-d', '--dns-count', type=int, default=5,
                        help='Number of recent DNS query entries shown in report output (default: 5).')
    parser.add_argument('-e', '--exclude-lan', action='store_true',
                        help='Exclude LAN-to-LAN traffic in 192.168.0.0/16, 172.0.0.0/8, and 10.0.0.0/8. Port 53 bypass applies unless -nodns is set.')
    parser.add_argument('-ee', '--exclude-extra', action='append', default=[], type=parse_ip_or_cidr, metavar='IP_OR_CIDR',
                        help='Exclude additional IP/CIDR targets (repeatable), e.g. -ee 208.10.10.11 or -ee 207.10.0.0/16.')
    parser.add_argument('-ii', '--include-only', action='append', default=[], metavar='IP_CIDR_OR_DOMAIN',
                        help='Capture only traffic matching these IP/CIDR/domain targets (repeatable). Domains resolve to current A/AAAA addresses.')
    parser.add_argument('-o', '--default-no-resolve', action='store_true',
                        help='Special startup switch: if this is the only arg, run -t 1 -n -g. Ignored when combined with other flags.')
    parser.add_argument('-nodns', '--no-dns-bypass', action='store_true',
                        help='Disable the -e port-53 bypass so DNS traffic is filtered like other traffic.')
    parser.add_argument('-r', '--resolve', action='store_true',
                        help='Resolve endpoint IPs to names using /etc/hosts, captured DNS, and reverse lookups.')
    parser.add_argument('-q', '--reverse-dns', action='store_true',
                        help='Enable reverse DNS queries (gethostbyaddr/dig -x/whois) on startup; OFF by default (toggle live with q).')
    parser.add_argument('-i', '--interface', type=str, default=None,
                        help='Capture interface (macOS examples: en0/en1; Linux examples: eth0/wlan0).')
    parser.add_argument('-m', '--merge-highport-sockets', action='store_true',
                        help='Consolidate sockets that only differ by ephemeral high ports (>=32768) to the same endpoint and port.')
    parser.add_argument('--version', action='version', version=f'%(prog)s {APP_VERSION}',
                        help='Show program version and exit.')

    cli_args = sys.argv[1:]
    passthrough_set = {'--poll', '-q', '--reverse-dns'}
    passthrough_flags = [arg for arg in cli_args if arg in passthrough_set]
    base_cli_args = [arg for arg in cli_args if arg not in passthrough_set]
    if len(base_cli_args) == 1 and base_cli_args[0] in ('-o', '--default-no-resolve'):
        expanded = ['-t', '1', '-n', '-g'] + passthrough_flags
        args = parser.parse_args(expanded)
    elif len(cli_args) == 1 and cli_args[0] in ('-h', '--help'):
        args = parser.parse_args()
    elif len(base_cli_args) == 0:
        expanded = ['-t', '1', '-n', '-e', '-g', '-r'] + passthrough_flags
        args = parser.parse_args(expanded)
    else:
        args = parser.parse_args()

    if args.time <= 0 or args.dns_count < 0:
        parser.error('refresh interval must be positive and DNS count non-negative')
    try:
        args.include_only = tuple(network for target in args.include_only for network in parse_ip_cidr_or_domain(target))
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))

    IS_ROOT = (not hasattr(os, "geteuid")) or (os.geteuid() == 0)
    RUN_UNPRIVILEGED = False

    # Socket creation - platform specific
    s = None
    if IS_LINUX:
        if IS_ROOT and not args.poll:
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            except socket.error as e:
                print(f'Socket creation error: {e}')
                print('Note: This script requires root/sudo privileges')
                sys.exit(1)
        else:
            RUN_UNPRIVILEGED = True
    elif IS_MACOS:
        # For macOS, use tcpdump in privileged mode and psutil polling in unprivileged mode or with --poll.
        if IS_ROOT and not args.poll:
            print(f"Running on macOS - using BPF packet capture")
        else:
            RUN_UNPRIVILEGED = True
    else:
        print(f"Unsupported operating system: {platform.system()}")
        sys.exit(1)

    if RUN_UNPRIVILEGED and psutil is None:
        print("Polling mode requires psutil. Install it with: pip install psutil")
        sys.exit(1)

    # Under sudo the capture already sees everything, so hostname
    # resolution and high-port consolidation are on by default there.
    if IS_ROOT:
        args.resolve = True
        args.merge_highport_sockets = True


    tracker = ConnectionTracker(
        unprivileged_mode=RUN_UNPRIVILEGED,
        privileged_poll=(RUN_UNPRIVILEGED and IS_ROOT),
    )
    shortcuts_enabled = enable_keyboard_shortcuts()
    next_sample = time.monotonic() + args.time
    last_size = None

    def print_report():
        no_truncation = not tracker.truncation_enabled
        display_count = sys.maxsize if no_truncation else args.count
        line_limit = None
        tracker.print_report(
            display_count,
            args.process,
            args.group,
            args.dns_count,
            line_limit,
            no_truncation=no_truncation,
        )

    def tick(signum=None, frame=None):
        # One-shot timer: never interrupt a render with another render. Key
        # presses redraw immediately without advancing the bandwidth history.
        nonlocal next_sample, last_size
        redraw = False
        if shortcuts_enabled:
            size = shutil.get_terminal_size()
            redraw = size != last_size
            last_size = size
            if select.select([sys.stdin], [], [], 0)[0]:
                keys = os.read(sys.stdin.fileno(), 64).decode('ascii', 'ignore')
                keys = keys.replace('\033[A', 'k').replace('\033[B', 'j')
                for key in keys:
                    if key == 'Q':
                        sys.exit(0)
                    redraw |= tracker.handle_key(key.lower())
        now = time.monotonic()
        if now >= next_sample:
            tracker._update_bandwidth_measurements()
            next_sample = now + args.time
            redraw = True
        if redraw:
            print_report()
        delay = max(.01, next_sample - time.monotonic())
        signal.setitimer(signal.ITIMER_REAL, min(.08, delay) if shortcuts_enabled else delay)

    signal.signal(signal.SIGALRM, tick)
    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
    if shortcuts_enabled:
        atexit.register(lambda: print('\033[0m'))

    if RUN_UNPRIVILEGED:
        mode_label = "polling (root)" if IS_ROOT else "polling"
    else:
        mode_label = "privileged"
    print(f"{Colors.GREEN}UNPA NetHound v{APP_VERSION} {mode_label} monitor - Press Ctrl+C to exit{Colors.RESET}")
    print(f"{Colors.CYAN}Running on: {platform.system()} {platform.release()}{Colors.RESET}")
    if args.no_local:
        print(f"{Colors.YELLOW}Excluding localhost traffic (localhost and 127.0.0.0/24){Colors.RESET}")
    if args.exclude_lan:
        print(f"{Colors.YELLOW}Excluding LAN traffic (192.168.0.0/16 172.0.0.0/8 10.0.0.0/8){Colors.RESET}")
    if args.exclude_extra:
        extra_ranges_str = ", ".join(str(network) for network in args.exclude_extra)
        print(f"{Colors.YELLOW}Excluding additional ranges: {extra_ranges_str}{Colors.RESET}")
    if args.include_only:
        include_ranges_str = ", ".join(str(network) for network in args.include_only)
        print(f"{Colors.YELLOW}Including only ranges: {include_ranges_str}{Colors.RESET}")
    if args.no_dns_bypass:
        print(f"{Colors.YELLOW}DNS port 53 bypass disabled for -e filtering{Colors.RESET}")
    if args.process:
        print(f"{Colors.YELLOW}Filtering for process: {args.process}{Colors.RESET}")
    if args.group:
        print(f"{Colors.YELLOW}Grouping connections by process{Colors.RESET}")
    if args.resolve:
        print(f"{Colors.YELLOW}DNS resolution enabled (using /etc/hosts, captured DNS, and reverse lookups){Colors.RESET}")
    if args.merge_highport_sockets:
        print(f"{Colors.YELLOW}Merging close-range high-port sockets enabled (-m){Colors.RESET}")
    if RUN_UNPRIVILEGED:
        poll_kind = "Privileged polling mode" if IS_ROOT else "Unprivileged polling mode"
        print(f"{Colors.YELLOW}{poll_kind}: packet counts are estimated from interface packet deltas and weighted by socket class/activity{Colors.RESET}")
        if tracker.unpriv_monitor_interface:
            print(f"{Colors.YELLOW}Polling mode scoped to interface: {tracker.unpriv_monitor_interface}{Colors.RESET}")
    if shortcuts_enabled:
        print(f"{Colors.YELLOW}Press ? for keyboard shortcuts or Q to quit.{Colors.RESET}")
    print(f"{Colors.GREEN}Generating reports every {args.time} seconds...{Colors.RESET}")

    # Unprivileged polling mode (Linux/macOS userland path)
    if RUN_UNPRIVILEGED:
        tick()
        try:
            while True:
                tracker.poll()
                time.sleep(1)
        except KeyboardInterrupt:
            pass

    # macOS packet capture using tcpdump
    elif IS_MACOS:
        # Determine interface
        interface = args.interface
        if not interface:
            # Try to auto-detect active interface
            try:
                route_output = subprocess.check_output(['route', '-n', 'get', 'default']).decode('utf-8')
                interface_match = re.search(r'interface:\s*(\S+)', route_output)
                if interface_match:
                    interface = interface_match.group(1)
                else:
                    interface = 'en0'  # Default fallback
            except:
                interface = 'en0'  # Default fallback

        print(f"{Colors.CYAN}Capturing on interface: {interface}{Colors.RESET}")
        print(f"{Colors.YELLOW}Note: Process mapping uses lsof (may have limited info for some connections){Colors.RESET}")

        # Start tcpdump process
        tcpdump_cmd = ['tcpdump', '-i', interface, '-n', '-e', '-xx', '-l']
        tcpdump_process = subprocess.Popen(
            tcpdump_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=1
        )

        tick()

        # Read from tcpdump and parse packets
        packet_buffer = b''
        try:
            for line in iter(tcpdump_process.stdout.readline, b''):
                try:
                    line = line.decode('utf-8', errors='ignore').strip()

                    # Parse hex dump lines (starting with 0x)
                    if line.startswith('0x'):
                        hex_part = line.split(':')[1].strip() if ':' in line else line[4:].strip()
                        hex_bytes = hex_part.replace(' ', '')
                        packet_buffer += bytes.fromhex(hex_bytes)
                    elif packet_buffer:
                        # Process accumulated packet
                        if len(packet_buffer) >= 14:
                            result = parse_ethernet(packet_buffer)
                            if result[0] is not None:
                                eth_protocol, src_mac, dest_mac, ip_packet = result
                                if eth_protocol in (ETH_PROTO_IPV4, ETH_PROTO_IPV6) and ip_packet:
                                    if eth_protocol == ETH_PROTO_IPV4:
                                        result = parse_ip(ip_packet)
                                    else:
                                        result = parse_ipv6(ip_packet)
                                    if result[0] is not None:
                                        protocol, src_addr, dst_addr, transport_packet, ip_total_len = result
                                        is_port_53 = is_port_53_traffic(protocol, transport_packet)
                                        if args.no_local and is_local_traffic(src_addr, dst_addr):
                                            packet_buffer = b''
                                            continue
                                        if args.exclude_lan and (args.no_dns_bypass or not is_port_53) and is_lan_traffic(src_addr, dst_addr):
                                            packet_buffer = b''
                                            continue
                                        if args.exclude_extra and (is_excluded_extra_addr(src_addr) or is_excluded_extra_addr(dst_addr)):
                                            packet_buffer = b''
                                            continue
                                        if args.include_only and not is_include_only_traffic(src_addr, dst_addr):
                                            packet_buffer = b''
                                            continue
                                        if protocol == 6:  # TCP
                                            result = parse_tcp(transport_packet)
                                            if result[0] is not None:
                                                src_port, dst_port = result
                                                tracker.add_packet(protocol, src_addr, src_port, dst_addr, dst_port, ip_total_len, transport_packet)
                                        elif protocol == 17:  # UDP
                                            result = parse_udp(transport_packet)
                                            if result[0] is not None:
                                                src_port, dst_port = result
                                                tracker.add_packet(protocol, src_addr, src_port, dst_addr, dst_port, ip_total_len, transport_packet)
                                        else:
                                            tracker.add_packet(protocol, src_addr, 0, dst_addr, 0, ip_total_len)
                        packet_buffer = b''
                except Exception as e:
                    packet_buffer = b''
                    continue
        finally:
            tcpdump_process.terminate()
            tcpdump_process.wait()

    else:
        # Linux packet capture
        tick()
        try:
            while True:
                packet, addr = s.recvfrom(65535)
                result = parse_ethernet(packet)
                if result[0] is None:
                    continue
                eth_protocol, src_mac, dest_mac, ip_packet = result
                if eth_protocol in (ETH_PROTO_IPV4, ETH_PROTO_IPV6):
                    if eth_protocol == ETH_PROTO_IPV4:
                        result = parse_ip(ip_packet)
                    else:
                        result = parse_ipv6(ip_packet)
                    if result[0] is None:
                        continue
                    protocol, src_addr, dst_addr, transport_packet, ip_total_len = result
                    is_port_53 = is_port_53_traffic(protocol, transport_packet)
                    if args.no_local and is_local_traffic(src_addr, dst_addr):
                        continue
                    if args.exclude_lan and (args.no_dns_bypass or not is_port_53) and is_lan_traffic(src_addr, dst_addr):
                        continue
                    if args.exclude_extra and (is_excluded_extra_addr(src_addr) or is_excluded_extra_addr(dst_addr)):
                        continue
                    if args.include_only and not is_include_only_traffic(src_addr, dst_addr):
                        continue
                    if protocol == 6:
                        result = parse_tcp(transport_packet)
                        if result[0] is not None:
                            src_port, dst_port = result
                            tracker.add_packet(protocol, src_addr, src_port, dst_addr, dst_port, ip_total_len)
                    elif protocol == 17:
                        result = parse_udp(transport_packet)
                        if result[0] is not None:
                            src_port, dst_port = result
                            tracker.add_packet(protocol, src_addr, src_port, dst_addr, dst_port, ip_total_len, transport_packet)
                    else:
                        tracker.add_packet(protocol, src_addr, 0, dst_addr, 0, ip_total_len)
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
