"""Socket adapter for encrypted WinBox frames on RouterOS MAC server UDP."""
import ipaddress
import re
import secrets
import socket
import struct
import threading
import time
from contextlib import suppress

import psutil

PORT = 20561
WINBOX = 0x0F90
HEADER = struct.Struct('!BB6s6sHHI')
MASK = 0xffffffff
START, DATA, ACK, PING, PONG, END = 0, 1, 2, 4, 5, 255


def is_mac(host):
    return bool(re.fullmatch(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', host))


def normalize(host):
    if not is_mac(host):
        raise ValueError('Expected MAC address AA:BB:CC:DD:EE:FF')
    value = bytes.fromhex(host.replace('-', '').replace(':', ''))
    if value[0] & 1 or not any(value):
        raise ValueError('A unicast device MAC is required')
    return value.hex(':').upper()


def adapters():
    states = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if name not in states or not states[name].isup:
            continue
        link = next((a.address for a in addresses if a.family == psutil.AF_LINK), '')
        try:
            mac = normalize(link)
        except ValueError:
            continue
        for addr in addresses:
            if addr.family == socket.AF_INET and addr.netmask:
                network = ipaddress.IPv4Network((addr.address, addr.netmask), strict=False)
                if not network.is_loopback and network.prefixlen < 31:
                    yield name, mac, str(network.broadcast_address)
                    break


def adapter(interface=None):
    choices = [item for item in adapters() if interface is None or item[0] == interface]
    if len(choices) != 1:
        raise ValueError('Select one active LAN adapter using interface. Use discovery action mac_interfaces.')
    return choices[0]


class MacSocket:
    def __init__(self, host, interface=None, timeout=10):
        self.remote = bytes.fromhex(normalize(host).replace(':', ''))
        name, local, broadcast = adapter(interface)
        self.local = bytes.fromhex(local.replace(':', ''))
        self.destination = (broadcast, PORT)
        self.key = secrets.randbelow(65535) + 1
        self.tx = self.rx = 0
        self.timeout = timeout
        self._expected = None
        self._ack = threading.Event()
        self._done = threading.Event()
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._reader, self._writer = socket.socketpair()
        self._thread = threading.Thread(target=self._listen, daemon=True, name=f'winbox-mac-{name}')
        try:
            self._udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # Replies can originate from 0.0.0.0 and arrive as limited broadcasts.
            if hasattr(socket, 'IP_BOUND_IF'):
                self._udp.setsockopt(socket.IPPROTO_IP, socket.IP_BOUND_IF, socket.if_nametoindex(name))
            elif sum(addr == broadcast for _, _, addr in adapters()) > 1:
                raise OSError('Ambiguous subnet broadcast across multiple adapters')
            self._udp.bind(('', 0))
            self._udp.settimeout(0.25)
            self._reader.settimeout(timeout)
            self._thread.start()
            self._exchange(START, b'')
        except BaseException:
            self.close()
            raise

    def _emit(self, kind, offset, body=b''):
        packet = HEADER.pack(1, kind, self.local, self.remote, self.key, WINBOX, offset) + body
        self._udp.sendto(packet, self.destination)

    def _handle(self, packet):
        if len(packet) < HEADER.size:
            return
        version, kind, src, dst, service, key, offset = HEADER.unpack_from(packet)
        if (version, src, dst, service, key) != (1, self.remote, self.local, WINBOX, self.key):
            return
        if kind == ACK and offset == self._expected:
            self._ack.set()
        elif kind == DATA:
            if offset == self.rx:
                body = packet[HEADER.size:]
                self._writer.sendall(body)
                self.rx = (self.rx + len(body)) & MASK
            self._emit(ACK, self.rx)
        elif kind == PING:
            self._emit(PONG, offset)
        elif kind == END:
            self._done.set()

    def _listen(self):
        try:
            while not self._done.is_set():
                try:
                    packet, source = self._udp.recvfrom(65535)
                except socket.timeout:
                    continue
                if source[1] == PORT:
                    self._handle(packet)
        except OSError:
            pass
        finally:
            self._done.set()
            self._ack.set()
            self._writer.close()

    def _exchange(self, kind, body):
        self._expected = (self.tx + len(body)) & MASK
        self._ack.clear()
        deadline = time.monotonic() + self.timeout
        delay = 0.15
        while not self._done.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('MAC WinBox acknowledgement timed out')
            self._emit(kind, self.tx, body)
            if self._ack.wait(min(delay, remaining)) and not self._done.is_set():
                self.tx = self._expected
                self._expected = None
                return
            delay = min(1, delay * 2)
        raise ConnectionResetError('MAC WinBox session ended')

    def send(self, data):
        for start in range(0, len(data), 1400):
            self._exchange(DATA, data[start:start + 1400])
        return len(data)

    def recv(self, size):
        data = self._reader.recv(size)
        if not data:
            raise ConnectionResetError('MAC WinBox session ended')
        return data

    def fileno(self):
        return self._reader.fileno()

    def setblocking(self, value):
        self._reader.setblocking(value)

    def settimeout(self, value):
        self._reader.settimeout(value)

    def gettimeout(self):
        return self._reader.gettimeout()

    def close(self):
        if not self._done.is_set():
            with suppress(OSError):
                self._emit(END, self.tx)
        self._done.set()
        self._ack.set()
        self._udp.close()
        self._reader.close()
        self._writer.close()
        if self._thread.is_alive():
            self._thread.join(0.5)
