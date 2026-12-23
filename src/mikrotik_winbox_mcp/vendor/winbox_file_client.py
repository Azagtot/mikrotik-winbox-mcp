"""
MikroTik WinBox file client -- a single, self-contained Python module.

Connects to RouterOS over the WinBox protocol (TCP port 8291), authenticates
(EC-SRP5 for RouterOS >= 6.43, or legacy MD5 challenge-response), and encrypts
the session with AES-128-CBC. On top of that transport it performs file
operations over WinBox's M2 message protocol:

    list (top-level and nested directories), upload, download,
    mkdir, rename, move, delete.

The public class is WinboxFileClient. See PROTOCOL.md for the wire format.
"""

import socket
import secrets
import struct
import hashlib
import os
import sys
import time
import select

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA1, SHA256
from Crypto.Util.Padding import unpad
import ecdsa


class AuthenticationError(Exception):
    """Wrong username or password."""


class ConnectionError_(Exception):
    """Cannot connect to router or unsupported protocol."""


# ============================================================================
# Elliptic Curve Operations for EC-SRP5 Authentication
# ============================================================================

def _egcd(a, b):
    if a == 0:
        return (b, 0, 1)
    g, y, x = _egcd(b % a, a)
    return (g, x - (b // a) * y, y)

def _modinv(a, p):
    if a < 0:
        a = a % p
    g, x, y = _egcd(a, p)
    if g != 1:
        raise Exception('modular inverse does not exist')
    return x % p

def _legendre_symbol(a, p):
    l = pow(a, (p - 1)//2, p)
    return -1 if l == p - 1 else l

def _prime_mod_sqrt(a, p):
    a %= p
    if a == 0:
        return [0]
    if p == 2:
        return [a]
    if _legendre_symbol(a, p) != 1:
        return []
    if p % 4 == 3:
        x = pow(a, (p + 1) // 4, p)
        return [x, p - x]
    q, s = p - 1, 0
    while q % 2 == 0:
        s += 1
        q //= 2
    z = 1
    while _legendre_symbol(z, p) != -1:
        z += 1
    c = pow(z, q, p)
    x = pow(a, (q + 1) // 2, p)
    t = pow(a, q, p)
    m = s
    while t != 1:
        i, e = 0, 2
        for i in range(1, m):
            if pow(t, e, p) == 1:
                break
            e *= 2
        b = pow(c, 2**(m - i - 1), p)
        x = (x * b) % p
        t = (t * b * b) % p
        c = (b * b) % p
        m = i
    return [x, p - x]


class WCurve:
    def __init__(self):
        self._p = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed
        self._r = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
        self._mont_a = 486662
        self._conversion_from_m = self._mont_a * _modinv(3, self._p) % self._p
        self._conversion = (self._p - self._mont_a * _modinv(3, self._p)) % self._p
        self._a = 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144
        self._b = 0x7b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864
        self._h = 8
        self._curve = ecdsa.ellipticcurve.CurveFp(self._p, self._a, self._b, self._h)
        self._g = self.lift_x(9, 0)

    def lift_x(self, x, parity):
        x = x % self._p
        y_squared = (x**3 + self._mont_a * x**2 + x) % self._p
        x += self._conversion_from_m
        x %= self._p
        ys = _prime_mod_sqrt(y_squared, self._p)
        if ys:
            pt1 = ecdsa.ellipticcurve.PointJacobi(self._curve, x, ys[0], 1, self._r)
            pt2 = ecdsa.ellipticcurve.PointJacobi(self._curve, x, ys[1], 1, self._r)
            if pt1.y() & 1 == 1 and parity != 0:
                return pt1
            elif pt2.y() & 1 == 1 and parity != 0:
                return pt2
            elif pt1.y() & 1 == 0 and parity == 0:
                return pt1
            else:
                return pt2
        return -1

    def to_montgomery(self, pt):
        x = (pt.x() + self._conversion) % self._p
        return int(x).to_bytes(32, "big"), pt.y() & 1

    def gen_public_key(self, priv):
        priv = int.from_bytes(priv, "big")
        pt = priv * self._g
        return self.to_montgomery(pt)

    def redp1(self, x, parity):
        x = hashlib.sha256(x).digest()
        while True:
            x2 = hashlib.sha256(x).digest()
            pt = self.lift_x(int.from_bytes(x2, "big"), parity)
            if pt == -1:
                x = (int.from_bytes(x, "big") + 1).to_bytes(32, "big")
            else:
                break
        return pt

    def gen_password_validator_priv(self, username, password, salt):
        return hashlib.sha256(
            salt + hashlib.sha256((username + ":" + password).encode("utf-8")).digest()
        ).digest()

    def finite_field_value(self, a):
        return a % self._r


# ============================================================================
# Encryption Utilities
# ============================================================================

def get_sha2_digest(data):
    return SHA256.new(data).digest()

def HKDF(message):
    h = HMAC.new(b'\x00' * 0x40, b'', SHA1)
    h.update(message)
    h1 = h.digest()
    h2 = b''
    res = b''
    for i in range(0, 2):
        h = HMAC.new(h1, b'', SHA1)
        h.update(h2)
        h.update((i + 1).to_bytes(1, "big"))
        h2 = h.digest()
        res += h2
    return res[:0x24]

def gen_stream_keys(server, z):
    magic2 = b"On the client side, this is the send key; on the server side, it is the receive key."
    magic3 = b"On the client side, this is the receive key; on the server side, it is the send key."
    if server:
        txEnc = z + b'\00' * 40 + magic3 + b'\xf2' * 40
        rxEnc = z + b'\00' * 40 + magic2 + b'\xf2' * 40
    else:
        txEnc = z + b'\00' * 40 + magic2 + b'\xf2' * 40
        rxEnc = z + b'\00' * 40 + magic3 + b'\xf2' * 40
    sha = SHA1.new()
    sha.update(rxEnc)
    rxEnc = sha.digest()[:16]
    sha = SHA1.new()
    sha.update(txEnc)
    txEnc = sha.digest()[:16]
    send_key = HKDF(txEnc)
    receive_key = HKDF(rxEnc)
    return send_key[:0x10], receive_key[:0x10], send_key[0x10:], receive_key[0x10:]


# ============================================================================
# M2 Message Builder — 3-namespace TLV format
# ============================================================================

class M2:
    SYS_TO = (0x01, 0x00, 0xFF)
    SYS_FROM = (0x02, 0x00, 0xFF)
    SYS_REQUEST = (0x05, 0x00, 0xFF)
    SYS_REQID = (0x06, 0x00, 0xFF)
    SYS_CMD = (0x07, 0x00, 0xFF)

    SESSION_ID = (0x01, 0x00, 0xFE)
    FE000C = (0x0C, 0x00, 0xFE)

    @staticmethod
    def _key_header(key_tuple):
        return bytes([key_tuple[0], key_tuple[1], key_tuple[2]])

    @staticmethod
    def _user_key_header(key_id):
        return bytes([key_id & 0xFF, (key_id >> 8) & 0xFF, 0x00])

    @staticmethod
    def encode_bool(key_tuple, value):
        return M2._key_header(key_tuple) + bytes([0x01 if value else 0x00])

    @staticmethod
    def encode_u8(key_tuple, value):
        return M2._key_header(key_tuple) + bytes([0x09, value & 0xFF])

    @staticmethod
    def encode_u8_user(key_id, value):
        return M2._user_key_header(key_id) + bytes([0x09, value & 0xFF])

    @staticmethod
    def encode_u32(key_tuple, value):
        return M2._key_header(key_tuple) + bytes([0x08]) + struct.pack('<I', value)

    @staticmethod
    def encode_u32_user(key_id, value):
        return M2._user_key_header(key_id) + bytes([0x08]) + struct.pack('<I', value)

    @staticmethod
    def encode_u32_array(key_tuple, values):
        result = M2._key_header(key_tuple) + bytes([0x88])
        result += struct.pack('<H', len(values))
        for v in values:
            result += struct.pack('<I', v)
        return result

    @staticmethod
    def encode_string_user(key_id, value):
        data = value.encode('utf-8')
        hdr = M2._user_key_header(key_id)
        if len(data) > 255:
            return hdr + bytes([0x20]) + struct.pack('<H', len(data)) + data
        return hdr + bytes([0x21, len(data)]) + data

    @staticmethod
    def encode_raw_user(key_id, data):
        hdr = M2._user_key_header(key_id)
        if len(data) > 255:
            return hdr + bytes([0x30]) + struct.pack('<H', len(data)) + data
        return hdr + bytes([0x31, len(data)]) + data

    @staticmethod
    def encode_embedded_msg_user(key_id, inner_msg_body):
        inner = b'M2' + inner_msg_body
        hdr = M2._user_key_header(key_id)
        if len(inner) > 255:
            return hdr + bytes([0x28]) + struct.pack('<H', len(inner)) + inner
        return hdr + bytes([0x29, len(inner)]) + inner

    @staticmethod
    def build_initial_request(source_id):
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [13, 4])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, source_id])
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        body += M2.encode_u8(M2.SYS_REQID, 0)
        body += M2.encode_u8(M2.SYS_CMD, 7)
        return b'M2' + body

    @staticmethod
    def build_mepty_login(source_id, req_id, password, cols=80, rows=24):
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [76])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, source_id])
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        body += M2.encode_u32_user(5, cols)
        body += M2.encode_u32_user(6, rows)
        body += M2.encode_u8_user(8, 0)
        body += M2.encode_u8(M2.SYS_REQID, req_id)
        body += M2.encode_u32(M2.SYS_CMD, 0x0A0065)
        inner_body = M2.encode_u8_user(1, 0)
        body += M2.encode_embedded_msg_user(11, inner_body)
        body += M2.encode_string_user(7, "vt102")
        body += M2.encode_string_user(1, password)
        return b'M2' + body

    @staticmethod
    def build_mepty_data(source_id, session_id, counter, data=None):
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [76])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, source_id])
        body += M2.encode_u32_user(3, counter)
        body += M2.encode_u8(M2.SESSION_ID, session_id)
        body += M2.encode_u32(M2.SYS_CMD, 0x0A0067)
        if data is not None:
            body += M2.encode_raw_user(2, data)
        return b'M2' + body


# ============================================================================
# M2 Message Parser
# ============================================================================

class M2Parser:
    @staticmethod
    def parse(data):
        if not data or len(data) < 2:
            return {}
        if data[:2] != b'M2':
            return {}

        result = {}
        pos = 2
        while pos < len(data):
            if pos + 4 > len(data):
                break

            key_low = data[pos]
            key_high = data[pos + 1]
            namespace = data[pos + 2]
            type_byte = data[pos + 3]
            pos += 4

            full_key = (namespace << 16) | (key_high << 8) | key_low

            if type_byte == 0x00:
                result[full_key] = ('bool', False)
            elif type_byte == 0x01:
                result[full_key] = ('bool', True)
            elif type_byte == 0x09:
                if pos < len(data):
                    result[full_key] = ('u8', data[pos])
                    pos += 1
            elif type_byte == 0x08:
                if pos + 4 <= len(data):
                    val = struct.unpack_from('<I', data, pos)[0]
                    result[full_key] = ('u32', val)
                    pos += 4
            elif type_byte == 0x10:
                if pos + 8 <= len(data):
                    val = struct.unpack_from('<Q', data, pos)[0]
                    result[full_key] = ('u64', val)
                    pos += 8
            elif type_byte == 0x88:
                if pos + 2 <= len(data):
                    count = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    values = []
                    for _ in range(count):
                        if pos + 4 <= len(data):
                            values.append(struct.unpack_from('<I', data, pos)[0])
                            pos += 4
                    result[full_key] = ('u32_array', values)
            elif type_byte == 0x20:
                if pos + 2 <= len(data):
                    slen = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    if pos + slen <= len(data):
                        result[full_key] = ('string', data[pos:pos+slen].decode('utf-8', errors='replace'))
                        pos += slen
            elif type_byte == 0x21:
                if pos < len(data):
                    slen = data[pos]
                    pos += 1
                    if pos + slen <= len(data):
                        result[full_key] = ('string', data[pos:pos+slen].decode('utf-8', errors='replace'))
                        pos += slen
            elif type_byte == 0x30:
                if pos + 2 <= len(data):
                    rlen = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    if pos + rlen <= len(data):
                        result[full_key] = ('raw', data[pos:pos+rlen])
                        pos += rlen
            elif type_byte == 0x31:
                if pos < len(data):
                    rlen = data[pos]
                    pos += 1
                    if pos + rlen <= len(data):
                        result[full_key] = ('raw', data[pos:pos+rlen])
                        pos += rlen
            elif type_byte == 0x28:
                if pos + 2 <= len(data):
                    elen = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    if pos + elen <= len(data):
                        result[full_key] = ('msg', data[pos:pos+elen])
                        pos += elen
            elif type_byte == 0x29:
                if pos < len(data):
                    elen = data[pos]
                    pos += 1
                    if pos + elen <= len(data):
                        result[full_key] = ('msg', data[pos:pos+elen])
                        pos += elen
            elif type_byte == 0xA0:
                if pos + 2 <= len(data):
                    count = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    for _ in range(count):
                        if pos + 2 > len(data):
                            break
                        slen = struct.unpack_from('<H', data, pos)[0]
                        pos += 2
                        pos += slen
                    result[full_key] = ('str_array', None)
            elif type_byte == 0xA8:
                if pos + 2 <= len(data):
                    count = struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                    for _ in range(count):
                        if pos + 2 > len(data):
                            break
                        mlen = struct.unpack_from('<H', data, pos)[0]
                        pos += 2
                        pos += mlen
                    result[full_key] = ('msg_array', None)
            else:
                break

        return result

    @staticmethod
    def get_sys_to(parsed):
        key = 0xFF0001
        if key in parsed and parsed[key][0] == 'u32_array':
            return parsed[key][1]
        return None

    @staticmethod
    def get_sys_from(parsed):
        key = 0xFF0002
        if key in parsed and parsed[key][0] == 'u32_array':
            return parsed[key][1]
        return None

    @staticmethod
    def get_sys_cmd(parsed):
        key = 0xFF0007
        if key in parsed:
            return parsed[key][1]
        return None

    @staticmethod
    def get_sys_reqid(parsed):
        key = 0xFF0006
        if key in parsed:
            return parsed[key][1]
        return None

    @staticmethod
    def get_session_id(parsed):
        key = 0xFE0001
        if key in parsed:
            return parsed[key][1]
        return None

    @staticmethod
    def get_key2_raw(parsed):
        key = 0x000002
        if key in parsed and parsed[key][0] == 'raw':
            return parsed[key][1]
        return None

    @staticmethod
    def get_sys_status(parsed):
        key = 0xFF0008
        if key in parsed:
            return parsed[key][1]
        return None


# ============================================================================
# Terminal Client
# ============================================================================

class WinboxTerminalClient:
    def __init__(self, host, port=8291, timeout=10):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.socket = None
        self.w = WCurve()

        self.s_a = b''
        self.x_w_a = b''
        self.x_w_a_parity = 0

        self.send_aes_key = b''
        self.send_hmac_key = b''
        self.receive_aes_key = b''
        self.receive_hmac_key = b''
        self.authenticated = False

        self.encrypted = True
        self.auth_session_id = None

        self.source_id = 8
        self.req_id = 0
        self.session_id = None
        self.counter = 0
        self.recv_counter = 0
        self.recv_buf = b''

    def connect(self, interface=None):
        if ':' in self.host:
            from ..mac import MacSocket
            self.socket = MacSocket(self.host, interface, self.timeout)
            return
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.settimeout(self.timeout)
        self.socket.connect((self.host, self.port))

    def close(self):
        if self.socket:
            try:
                self.socket.close()
            except Exception:
                pass
            self.socket = None

    def authenticate(self, username, password):
        try:
            self._ec_srp5_authenticate(username, password)
        except ConnectionError_ as e:
            if ':' in self.host:
                raise
            err_msg = str(e)
            if "does not support EC-SRP5" in err_msg or "No response" in err_msg:
                allow_legacy = os.getenv("MIKROTIK_ALLOW_LEGACY_AUTH", "false").strip().lower() in ("true", "1")
                if not allow_legacy:
                    raise ConnectionError_(
                        "EC-SRP5 authentication failed or unsupported; refusing unencrypted legacy MD5 fallback "
                        "(set MIKROTIK_ALLOW_LEGACY_AUTH=true only for RouterOS < 6.43)."
                    ) from e
                self.close()
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.socket.settimeout(self.timeout)
                self.socket.connect((self.host, self.port))
                self._old_authenticate(username, password)
            else:
                raise

    def _ec_srp5_authenticate(self, username, password):
        self.s_a = secrets.token_bytes(32)
        self.x_w_a, self.x_w_a_parity = self.w.gen_public_key(self.s_a)

        msg = username.encode('utf-8') + b'\x00'
        msg += self.x_w_a + int(self.x_w_a_parity).to_bytes(1, "big")
        msg = len(msg).to_bytes(1, "big") + b'\x06' + msg
        self.socket.send(msg)

        self.socket.settimeout(3)
        try:
            resp = self.socket.recv(1024)
        except socket.timeout:
            raise ConnectionError_("No response from server — does not support EC-SRP5.")

        if not resp:
            raise ConnectionError_("Connection closed by server — WinBox may not be enabled.")

        if len(resp) < 2:
            raise ConnectionError_("Invalid response from server — not a WinBox service?")

        resp_len = resp[0]
        resp_tag = resp[1]
        resp = resp[2:]

        if resp_tag != 0x06:
            raise ConnectionError_(
                f"Server does not support EC-SRP5 (tag=0x{resp_tag:02x})."
            )

        if len(resp) != resp_len:
            raise ConnectionError_(
                f"Corrupted challenge response (expected {resp_len} bytes, got {len(resp)})."
            )

        if resp_len != 49:
            raise ConnectionError_(
                f"Unexpected challenge size ({resp_len} bytes, expected 49)."
            )

        x_w_b = resp[:32]
        x_w_b_parity = resp[32]
        salt = resp[33:49]

        i = self.w.gen_password_validator_priv(username, password, salt)
        x_gamma, _ = self.w.gen_public_key(i)
        v = self.w.redp1(x_gamma, 1)
        w_b = self.w.lift_x(int.from_bytes(x_w_b, "big"), x_w_b_parity)
        w_b += v

        j = get_sha2_digest(self.x_w_a + x_w_b)
        pt = int.from_bytes(i, "big") * int.from_bytes(j, "big")
        pt += int.from_bytes(self.s_a, "big")
        pt = self.w.finite_field_value(pt)
        pt = pt * w_b
        z, _ = self.w.to_montgomery(pt)
        secret = get_sha2_digest(z)

        client_cc = get_sha2_digest(j + z)
        msg = len(client_cc).to_bytes(1, "big") + b'\x06' + client_cc
        self.socket.send(msg)

        self.socket.settimeout(self.timeout)
        try:
            resp = self.socket.recv(1024)
        except socket.timeout:
            raise AuthenticationError("No confirmation from server — authentication failed.")

        if not resp or len(resp) < 3:
            raise AuthenticationError("Empty confirmation — wrong username or password.")

        server_cc = get_sha2_digest(j + client_cc + z)
        if resp[2:] != server_cc:
            raise AuthenticationError("Wrong username or password.")

        self.send_aes_key, self.receive_aes_key, self.send_hmac_key, self.receive_hmac_key = \
            gen_stream_keys(False, secret)

        self.authenticated = True

    def _send_raw_m2(self, msg):
        msg_len = len(msg)
        if msg_len < 0xFF:
            frame = bytes([msg_len + 2, 0x01, 0x00, msg_len]) + msg
        else:
            frame = bytes([0xFF, 0x01]) + struct.pack('>H', msg_len) + msg
        self.socket.send(frame)

    def _send_and_recv_raw(self, msg, timeout=5):
        self._send_raw_m2(msg)
        old_timeout = self.socket.gettimeout()
        self.socket.settimeout(timeout)
        try:
            data = self.socket.recv(65536)
            if data:
                self.recv_buf += data
        except socket.timeout:
            pass
        finally:
            self.socket.settimeout(old_timeout)
        messages = self._process_recv_buf_raw()
        return messages[0] if messages else None

    def _old_authenticate(self, username, password):
        self.encrypted = False

        # Step 1: request_list
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [2, 2])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, self.source_id])
        body += M2.encode_u32(M2.SYS_CMD, 7)
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        rid = self._next_req_id()
        body += M2.encode_u8(M2.SYS_REQID, rid)
        body += M2.encode_string_user(1, "list")
        msg = b'M2' + body

        resp = self._send_and_recv_raw(msg)
        if not resp:
            raise ConnectionError_("No response to list request — old auth failed.")

        parsed = M2Parser.parse(resp)
        session_id = M2Parser.get_session_id(parsed)
        if session_id is None:
            raise ConnectionError_("No session ID in list response.")
        self.auth_session_id = session_id

        # Step 2a: request_challenge setup
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [2, 2])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, self.source_id])
        body += M2.encode_u32(M2.SYS_CMD, 5)
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        rid = self._next_req_id()
        body += M2.encode_u8(M2.SYS_REQID, rid)
        body += M2.encode_u8(M2.SESSION_ID, session_id)
        msg = b'M2' + body
        self._send_raw_m2(msg)
        time.sleep(0.2)
        try:
            self.socket.settimeout(0.5)
            data = self.socket.recv(65536)
            if data:
                self.recv_buf += data
                self._process_recv_buf_raw()
        except (socket.timeout, BlockingIOError):
            pass

        # Step 2b: request_challenge
        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [13, 4])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, self.source_id])
        body += M2.encode_u32(M2.SYS_CMD, 4)
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        rid = self._next_req_id()
        body += M2.encode_u8(M2.SYS_REQID, rid)
        body += M2.encode_u8(M2.SESSION_ID, session_id)
        msg = b'M2' + body

        resp = self._send_and_recv_raw(msg)
        if not resp:
            raise ConnectionError_("No response to challenge request.")

        parsed = M2Parser.parse(resp)
        salt_entry = parsed.get(0x000009)
        if salt_entry is None or salt_entry[0] != 'raw':
            raise ConnectionError_("No salt in challenge response.")
        salt = salt_entry[1]

        # Step 3: login
        digest = hashlib.md5()
        digest.update(b'\x00')
        digest.update(password.encode('utf-8'))
        digest.update(salt)
        hashed = b'\x00' + digest.digest()

        body = b''
        body += M2.encode_u32_array(M2.SYS_TO, [13, 4])
        body += M2.encode_u32_array(M2.SYS_FROM, [0, self.source_id])
        body += M2.encode_u32(M2.SYS_CMD, 1)
        body += M2.encode_bool(M2.SYS_REQUEST, True)
        rid = self._next_req_id()
        body += M2.encode_u8(M2.SYS_REQID, rid)
        body += M2.encode_u8(M2.SESSION_ID, session_id)
        body += M2.encode_string_user(1, username)
        body += M2.encode_raw_user(9, salt)
        body += M2.encode_raw_user(10, hashed)
        msg = b'M2' + body

        resp = self._send_and_recv_raw(msg)
        if not resp:
            raise AuthenticationError("No response to login — authentication failed.")

        parsed = M2Parser.parse(resp)
        status = M2Parser.get_sys_status(parsed)
        if status is not None and status != 0:
            raise AuthenticationError("Wrong username or password (old auth).")

        self.authenticated = True

    def _encrypt_and_send(self, msg):
        if not self.encrypted:
            self._send_raw_m2(msg)
            return
        hmac_obj = HMAC.new(self.send_hmac_key, b'', SHA1)
        hmac_obj.update(msg)
        h = hmac_obj.digest()

        iv = secrets.token_bytes(0x10)
        aes = AES.new(self.send_aes_key, AES.MODE_CBC, iv)

        pad_byte = 0xf - len(msg + h) % 0x10
        padding = bytes([pad_byte]) * (pad_byte + 1)
        encrypted = aes.encrypt(msg + h + padding)

        msg_len = len(encrypted)
        full_msg = msg_len.to_bytes(2, "big") + iv + encrypted

        output = b''
        remaining = full_msg
        index = b'\x06'

        while True:
            frame_len = 0xff if len(remaining) >= 0xff else len(remaining)
            output += frame_len.to_bytes(1, "big") + index
            if len(remaining) >= 0xff:
                output += remaining[:0xff]
                remaining = remaining[0xff:]
            else:
                output += remaining
                break
            index = b'\xff'

        self.socket.send(output)

    def _try_extract_raw_frame(self):
        buf = self.recv_buf
        if len(buf) < 2:
            return None

        if buf[1] != 0x01:
            return b'', 1

        pos = 0
        assembled = b''

        while pos < len(buf):
            if pos + 2 > len(buf):
                return None

            chunk_len = buf[pos]
            pos += 2

            payload_bytes = chunk_len
            if pos + payload_bytes > len(buf):
                return None

            assembled += buf[pos:pos + payload_bytes]
            pos += payload_bytes

            if chunk_len < 0xFF:
                break

        if len(assembled) < 2:
            return b'', pos
        m2_body = assembled[2:]

        return m2_body, pos

    def _process_recv_buf_raw(self):
        messages = []
        while len(self.recv_buf) >= 4:
            result = self._try_extract_raw_frame()
            if result is None:
                break
            body, consumed = result
            self.recv_buf = self.recv_buf[consumed:]
            if body and len(body) >= 2 and body[:2] == b'M2':
                messages.append(body)
        return messages

    def _try_extract_frame(self):
        buf = self.recv_buf
        if len(buf) < 2:
            return None

        pos = 0
        assembled = b''

        while pos < len(buf):
            if pos + 2 > len(buf):
                return None

            chunk_len = buf[pos]
            pos += 2

            if pos == 2:
                payload_bytes = 0xff if chunk_len == 0xff else chunk_len
            else:
                payload_bytes = chunk_len

            if pos + payload_bytes > len(buf):
                return None

            assembled += buf[pos:pos + payload_bytes]
            pos += payload_bytes

            if chunk_len < 0xff:
                break

        return assembled, pos

    def _decrypt_assembled(self, assembled):
        if len(assembled) < 2 + 16:
            return None

        assembled = assembled[2:]

        if len(assembled) < 0x10:
            return None

        iv = assembled[:0x10]
        encrypted = assembled[0x10:]

        if len(encrypted) == 0 or len(encrypted) % 16 != 0:
            return None

        aes = AES.new(self.receive_aes_key, AES.MODE_CBC, iv)
        decrypted = aes.decrypt(encrypted)

        if decrypted[-1] != 0:
            try:
                decrypted = unpad(decrypted, AES.block_size)
            except ValueError:
                return None
        decrypted = decrypted[:-1]

        if len(decrypted) < 20:
            return None
        decrypted = decrypted[:-20]

        return decrypted

    def _process_recv_buf(self):
        if not self.encrypted:
            return self._process_recv_buf_raw()

        messages = []
        while len(self.recv_buf) >= 2:
            result = self._try_extract_frame()
            if result is None:
                break
            assembled, consumed = result
            self.recv_buf = self.recv_buf[consumed:]

            decrypted = self._decrypt_assembled(assembled)
            if decrypted is not None:
                messages.append(decrypted)
        return messages

    def _receive_and_decrypt(self, timeout=None):
        old_timeout = self.socket.gettimeout()
        if timeout is not None:
            self.socket.settimeout(timeout)
        try:
            data = self.socket.recv(65536)
            if data:
                self.recv_buf += data
        except socket.timeout:
            pass
        except BlockingIOError:
            pass
        finally:
            self.socket.settimeout(old_timeout)

        return self._process_recv_buf()

    def send_encrypted(self, msg):
        self._encrypt_and_send(msg)

    def send_and_receive(self, msg, timeout=5):
        if not self.encrypted:
            return self._send_and_recv_raw(msg, timeout)
        self._encrypt_and_send(msg)
        messages = self._receive_and_decrypt(timeout)
        if messages:
            return messages[0]
        return None

    def _next_req_id(self):
        self.req_id += 1
        return self.req_id

    def _inject_auth_session(self, msg):
        if self.encrypted or self.auth_session_id is None:
            return msg
        return msg + M2.encode_u8(M2.SESSION_ID, self.auth_session_id)

    def open_terminal(self, password, cols=80, rows=24):
        msg = M2.build_initial_request(self.source_id)
        msg = self._inject_auth_session(msg)
        resp = self.send_and_receive(msg)
        if resp:
            parsed = M2Parser.parse(resp)
            sys_to = M2Parser.get_sys_to(parsed)
            if sys_to and len(sys_to) >= 2:
                self.source_id = sys_to[1]

        rid = self._next_req_id()
        msg = M2.build_mepty_login(self.source_id, rid, password, cols, rows)
        msg = self._inject_auth_session(msg)
        self._encrypt_and_send(msg)

        self.socket.settimeout(5)
        attempts = 0
        while attempts < 20:
            attempts += 1
            if self.encrypted:
                messages = self._receive_and_decrypt(timeout=3)
            else:
                try:
                    data = self.socket.recv(65536)
                    if data:
                        self.recv_buf += data
                except socket.timeout:
                    pass
                messages = self._process_recv_buf_raw()
            for m in messages:
                parsed = M2Parser.parse(m)
                sid = M2Parser.get_session_id(parsed)
                if sid is not None:
                    sys_from = M2Parser.get_sys_from(parsed)
                    if sys_from and 76 in sys_from:
                        self.session_id = sid
                        return True
            if self.session_id is not None:
                return True

        return False

    def send_ready_signal(self):
        msg = M2.build_mepty_data(self.source_id, self.session_id, self.counter)
        self._encrypt_and_send(msg)

    def send_ack(self):
        msg = M2.build_mepty_data(self.source_id, self.session_id, self.recv_counter)
        self._encrypt_and_send(msg)

    def send_terminal_input(self, data):
        msg = M2.build_mepty_data(self.source_id, self.session_id, self.counter, data)
        self._encrypt_and_send(msg)
        self.counter += len(data)

    def receive_terminal_output(self, timeout=0.5):
        """Receive terminal data, looping until timeout with no new data.

        Uses select() internally — works regardless of socket blocking mode.
        Collects all available M2 terminal messages and extracts raw output.
        Sends ACK after collecting data to acknowledge receipt.

        Args:
            timeout: Maximum seconds to wait for data (default 0.5)

        Returns:
            Raw terminal output bytes (may be empty if no data arrived)
        """
        output = b''
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.01, deadline - time.time())
            rlist, _, _ = select.select(
                [self.socket], [], [], min(remaining, 0.2)
            )
            if self.socket in rlist:
                try:
                    data = self.socket.recv(65536)
                    if not data:
                        break  # Connection closed
                    self.recv_buf += data
                except (BlockingIOError, OSError):
                    pass

            messages = self._process_recv_buf()
            for m in messages:
                parsed = M2Parser.parse(m)
                raw = M2Parser.get_key2_raw(parsed)
                if raw:
                    output += raw
                    self.recv_counter += len(raw)

            if messages and output:
                self.send_ack()

        return output

    # ------------------------------------------------------------------
    # Unified interface aliases (API parity with MACTelnetClient)
    # ------------------------------------------------------------------

    def send_data(self, data):
        """Alias for send_terminal_input() — unified interface."""
        self.send_terminal_input(data)

    def recv_data(self, timeout=0.5):
        """Alias for receive_terminal_output() — unified interface."""
        return self.receive_terminal_output(timeout)

    def send_keepalive(self):
        """Send NUL byte keepalive and drain any stale response.

        Keeps the WinBox session alive during idle periods.
        The NUL byte is harmless to the RouterOS terminal.
        """
        self.send_terminal_input(b'\x00')
        # Quick drain of any response to the NUL byte
        self.receive_terminal_output(timeout=0.1)


# ============================================================================
# File-management client (handlers [2,2] file-store and [72,5] object-model)
# ============================================================================

# ---- file-store handler [2,2] ----
FS_TO = [2, 2]
FS_CREATE, FS_WRITE, FS_OPEN, FS_READ, FS_LIST = 1, 2, 3, 4, 7
CHUNK = 32168
KEY_NAME, KEY_SIZE, KEY_DATA, KEY_EOF = 1, 2, 3, 4
K_SESSION = M2.SESSION_ID

# ---- object-model handler [72,5] verbs ----
OM_TO       = [72, 5]
OM_GET      = 0xFE0001
OM_QUERY    = 0xFE0002
OM_SET      = 0xFE0003   # rename + move
OM_DETAIL   = 0xFE0004
OM_ADD      = 0xFE0005   # mkdir
OM_REMOVE   = 0xFE0006   # delete
OM_SUBSCRIBE= 0xFE0012   # list (subscribe)
OM_REARM    = 0xFE0017   # notify-ack / credit re-arm
OM_UNSUBSCRIBE = 0xFE0013 # unsubscribe (subscribe body with SYS_CMD flipped)
OM_ARRAY    = 0xFE0002
OM_CURSOR   = 0xFE0003
STD_NAME    = 0xFE0010

ERROR_CODES = {
    0xfe0002: "not implemented", 0xfe0003: "not implemented",
    0xfe0004: "object does not exist", 0xfe000b: "object does not exist",
    0xfe0007: "object already exists", 0xfe0009: "not permitted",
    0xfe000c: "busy", 0xfe000d: "timeout",
}

# ---- exact wire-field encoders (match captured bytes) ----
def _strf(low, high, ns, s):
    b = s.encode() if isinstance(s, str) else s
    if len(b) < 256:
        return bytes([low, high, ns, 0x21, len(b)]) + b
    return bytes([low, high, ns, 0x20]) + struct.pack("<H", len(b)) + b
def _u8f(low, high, ns, v):
    return bytes([low, high, ns, 0x09, v & 0xff])
def _msgf(low, high, ns, payload):
    if len(payload) < 256:
        return bytes([low, high, ns, 0x29, len(payload)]) + payload
    return bytes([low, high, ns, 0x28]) + struct.pack("<H", len(payload)) + payload
def _std_name_msg(name):
    nb = name.encode() if isinstance(name, str) else name
    return b"M2" + _strf(0x10, 0x00, 0xfe, nb)          # M2{ STD_NAME=name }


class WinboxFileError(Exception):
    def __init__(self, code, msg):
        self.code = code; self.msg = msg
        cs = ("0x%x" % code) if isinstance(code, int) else str(code)
        super().__init__("%s: %s" % (cs, msg))


class Looper:
    """Source-id allocation: lowest free slot, reusing freed slots, else append."""
    def __init__(self): self.slots = ["null"]   # slot 0 = invalid/null source, never allocated
    def reserve(self, idx, tag="session"):
        while len(self.slots) <= idx: self.slots.append(None)
        self.slots[idx] = tag
    def register(self, tag="handler"):
        for i, s in enumerate(self.slots):
            if s is None: self.slots[i] = tag; return i
        self.slots.append(tag); return len(self.slots) - 1
    def unregister(self, idx):
        if 0 <= idx < len(self.slots): self.slots[idx] = None


class AsyncCollector:
    """Adaptive receive loop for a subscription's object stream. RouterOS sends no
    end-of-listing marker, so completion is detected from timing. A subscribe first emits
    a leading zero-object acknowledgement; on_msg(raw) returns True only for packets that
    carry objects, and both the first-data wait and completion are measured on data packets
    alone. Completion is declared when the silence since the last data packet exceeds
    max(min_gap, k * largest observed inter-packet gap). Returns True if at least one data
    packet was seen."""
    def __init__(self, first_wait=0.35, k=6.0, min_gap=0.050, poll=0.004, hard_cap=10.0):
        self.first_wait = first_wait; self.k = k; self.min_gap = min_gap
        self.poll = poll; self.hard_cap = hard_cap
    def collect(self, recv, on_msg):
        t0 = time.time(); hard = t0 + self.hard_cap
        last_data = None; maxgap = 0.0
        while time.time() < hard:
            msgs = recv(self.poll); got = False
            for m in (msgs or []):
                if on_msg(m): got = True
            now = time.time()
            if got:
                if last_data is not None:
                    g = now - last_data
                    if g > maxgap: maxgap = g
                last_data = now
            if last_data is None:
                if now - t0 > self.first_wait: break
            elif now - last_data > max(self.min_gap, self.k * maxgap):
                break
        return last_data is not None


class WinboxFileClient:
    """Owns its own connection per instance, or reuses a connection passed as ``transport``."""
    def __init__(self, host=None, port=8291, username="admin", password="", transport=None, interface=None):
        self.interface = interface
        self.host = host; self.port = port
        self.username = username; self.password = password
        self.transport = transport; self.c = transport
        self._own = transport is None
        self.looper = Looper()

    def connect(self):
        if self.transport is not None:
            self.c = self.transport
            self.looper.reserve(self.c.source_id)
            self.om_src = self.looper.register("filebrowser")
            return self
        c = WinboxTerminalClient(self.host, self.port)
        try:
            c.connect(interface=self.interface)
            c.authenticate(self.username, self.password)
            r = c.send_and_receive(M2.build_initial_request(c.source_id))
            st = M2Parser.get_sys_to(M2Parser.parse(r)) if r else None
        except Exception:
            c.close()
            raise
        if st and len(st) >= 2: c.source_id = st[1]
        self.c = c; self.looper.reserve(c.source_id)
        self.om_src = self.looper.register("filebrowser")
        return self

    def close(self):
        if self._own and self.c:
            try: self.c.close()
            except Exception: pass
        self.c = None
    def __enter__(self): return self.connect()
    def __exit__(self, *a): self.close()

    # ---- single transaction: send, then read until our reply (matched by SYS_REQID) ----
    def _txn(self, body, rid, timeout=6.0):
        c = self.c
        c._encrypt_and_send(b"M2" + body)
        deadline = time.time() + timeout
        while time.time() < deadline:
            msgs = c._receive_and_decrypt(timeout=0.5)
            if not msgs:
                continue
            for m in msgs:
                pr = M2Parser.parse(m)
                r = pr.get(0xff0006)
                if r is not None and (r[1] & 0xff) == (rid & 0xff):
                    return m, pr
        raise WinboxFileError(0, "no reply to req %d (timeout)" % rid)

    def _fs_head(self, cmd, rid):
        c = self.c
        b  = M2.encode_u32_array(M2.SYS_TO, FS_TO)
        b += M2.encode_u32_array(M2.SYS_FROM, [0, c.source_id])
        b += M2.encode_bool(M2.SYS_REQUEST, True)
        b += M2.encode_u8(M2.SYS_REQID, rid)
        b += M2.encode_u8(M2.SYS_CMD, cmd)
        return b

    def _om_head(self, verb, rid):
        b  = M2.encode_u32_array(M2.SYS_TO, OM_TO)
        b += M2.encode_u32_array(M2.SYS_FROM, [0, self.om_src])
        b += M2.encode_bool(M2.SYS_REQUEST, True)
        b += M2.encode_u32(M2.SYS_CMD, verb)
        b += M2.encode_u8(M2.SYS_REQID, rid)
        return b

    def _check_error(self, pr):
        err = pr.get(0xff0009)
        if err is not None:
            raise WinboxFileError(err[1] if isinstance(err[1], int) else 0,
                                  err[1] if isinstance(err[1], str) else str(err[1]))
        stt = pr.get(0xff0003)
        if stt and stt[1] != 2:
            code = stt[1]
            raise WinboxFileError(code, ERROR_CODES.get(code, "action failed (status=0x%x)" % code))

    def _check_om_error(self, pr):
        err = pr.get(0xff0009)
        if err is not None:
            raise WinboxFileError(err[1] if isinstance(err[1], int) else 0,
                                  err[1] if isinstance(err[1], str) else str(err[1]))

    def upload(self, remote_path, data):
        c = self.c; rid = c._next_req_id()
        b = self._fs_head(FS_CREATE, rid) + M2.encode_u32_user(KEY_SIZE, len(data)) + M2.encode_string_user(KEY_NAME, remote_path)
        _, pr = self._txn(b, rid); self._check_error(pr)
        sid = M2Parser.get_session_id(pr)
        if sid is None: raise WinboxFileError(0, "create: no session (%r)" % (pr.get(0xff0003),))
        off = 0
        while off < len(data) or off == 0:
            chunk = data[off:off+CHUNK]; off += len(chunk); last = off >= len(data)
            rid = c._next_req_id()
            b = self._fs_head(FS_WRITE, rid) + M2.encode_u32(K_SESSION, sid) + M2.encode_raw_user(KEY_DATA, chunk) + M2.encode_bool((KEY_EOF,0,0), last)
            _, pr = self._txn(b, rid); self._check_error(pr)
            if last: break
        return len(data)

    def download(self, remote_path):
        c = self.c; rid = c._next_req_id()
        b = self._fs_head(FS_OPEN, rid) + M2.encode_string_user(KEY_NAME, remote_path)
        _, pr = self._txn(b, rid); self._check_error(pr)
        sid = M2Parser.get_session_id(pr)
        if sid is None: raise WinboxFileError(0, "open: no session (%r)" % (pr.get(0xff0003),))
        szt = pr.get(0x000002); size = szt[1] if szt else None
        out = b""; guard = 0
        while guard < 1000000:
            guard += 1
            rid = c._next_req_id()
            b = self._fs_head(FS_READ, rid) + M2.encode_u32(K_SESSION, sid) + M2.encode_u32_user(KEY_SIZE, CHUNK)
            _, pr = self._txn(b, rid); self._check_error(pr)
            d = pr.get(0x000003); eof = pr.get(0x000004)
            if d: out += d[1]
            if (eof and eof[1]) or (not d) or (size is not None and len(out) >= size): break
        return out

    def _om(self, verb, fields, timeout=6.0):
        c = self.c; rid = c._next_req_id()
        raw, pr = self._txn(self._om_head(verb, rid) + fields, rid, timeout)
        self._check_om_error(pr)
        return raw, pr

    def mkdir(self, name, parent=""):
        self._om(OM_ADD, _u8f(0x03,0,0,5) + _strf(0x35,0,0,parent) + _strf(0x01,0,0,name) + _strf(0x06,0,0,"")); return True
    def rename(self, old, new):
        self._om(OM_SET, _u8f(0x03,0,0,0) + _msgf(0x26,0,0xfe,_std_name_msg(old)) + _strf(0x01,0,0,new) + _strf(0x06,0,0,old) + _msgf(0x33,0,0,b"")); return True
    def move(self, name, dest_dir):
        self._om(OM_SET, _u8f(0x03,0,0,0) + _msgf(0x26,0,0xfe,_std_name_msg(name)) + _strf(0x01,0,0,name) + _strf(0x06,0,0,name) + _msgf(0x33,0,0,_std_name_msg(dest_dir))); return True
    def delete(self, name):
        self._om(OM_REMOVE, _msgf(0x26,0,0xfe,_std_name_msg(name))); return True

    def _om_rearm(self, src, granted):
        """Re-arm the subscription credit window (verb 0xFE0017): refill 0xff0012 (added to the
        remaining credits, server-side). Keeps directories larger than one window streaming; a
        re-arm past the end of the listing simply yields no further objects."""
        c = self.c
        # fire-and-forget: no SYS_REQUEST, no request id
        b  = M2.encode_u32_array(M2.SYS_TO, OM_TO) + M2.encode_u32_array(M2.SYS_FROM, [0, src])
        b += M2.encode_u32(M2.SYS_CMD, OM_REARM)
        b += bytes.fromhex("1200ff08") + struct.pack("<I", granted)
        c._encrypt_and_send(b"M2" + b)

    def _list_names(self, elems):
        """Unique real file/dir names among parsed object elems (drops the proxy/version object)."""
        s = set()
        for bb in elems:
            pr = M2Parser.parse(bb); nm = pr.get(0x1)
            if nm and nm[0] == "string" and nm[1] and "proxy" not in nm[1]:
                s.add(nm[1])
        return s

    def list(self, collector=None, path=""):
        """List the objects in a directory (root by default; ``path`` selects a subdirectory).

        Subscribes (0xfe0012) from a fresh source with a 1000-credit window. As each notify
        (0xfe000b) of N objects arrives the remaining credit count is decremented; when it drops
        below 500 the client re-arms (0xfe0017, granting 1000 - remaining) to refill the window,
        so the whole directory streams without stalling. RouterOS emits no completion signal, so
        the end is detected once the stream goes quiet (see AsyncCollector). The subscription is
        released with an unsubscribe (0xfe0013) before returning."""
        c = self.c; elems = []; AA = bytes([0xa8])
        col = collector or AsyncCollector()
        WINDOW = 1000; REARM_BELOW = 500
        def objcount(raw):
            n = 0; j = raw.find(AA)
            if j < 0: return 0
            try:
                cnt = struct.unpack_from("<H", raw, j + 1)[0]; q = j + 3
                for _ in range(cnt):
                    el = struct.unpack_from("<H", raw, q)[0]; q += 2
                    if raw[q:q + 2] == b"M2": n += 1
                    q += el
            except Exception: pass
            return n
        def collect(raw):
            pos = 0
            while True:
                j = raw.find(AA, pos)
                if j < 0: break
                try:
                    cnt = struct.unpack_from("<H", raw, j + 1)[0]; q = j + 3; ok = True; tmp = []
                    for _ in range(cnt):
                        el = struct.unpack_from("<H", raw, q)[0]; q += 2
                        bb = raw[q:q + el]; q += el
                        if bb[:2] != b"M2": ok = False; break
                        tmp.append(bb)
                    if ok and 0 < cnt < 100000:
                        for bb in tmp: elems.append(bb); collect(bb)
                        pos = q; continue
                except Exception: pass
                pos = j + 1
        rid = c._next_req_id()
        self._txn(self._om_head(OM_DETAIL, rid) + bytes([0x0c,0x00,0xfe,0x08]) + struct.pack("<I", 0x20000000) + bytes([0x04,0x00,0xfe,0x09,0x00]), rid)
        rid = c._next_req_id(); self._txn(self._om_head(OM_GET, rid), rid)
        src = self.looper.register("filebrowser")
        # Scope: the 0xfe0016 query element's key 0x0033 carries the subdirectory path as
        # M2{ STD_NAME(0xfe0010) = path } (empty 0x0033 = root). list(path="a/b") lists a/b.
        if path:
            _pb = path.encode() if isinstance(path, str) else path
            _std = bytes.fromhex("4d32") + bytes([0x10,0x00,0xfe,0x21,len(_pb)]) + _pb   # M2{STD_NAME=path}
            _scope = bytes([0x33,0x00,0x00,0x29,len(_std)]) + _std                          # 0x0033 = msg{...}
        else:
            _scope = bytes.fromhex("3300002900")                                           # 0x0033 = empty (root)
        elem = bytes.fromhex("4d32") + bytes.fromhex("1700fe0900") + _scope
        # The subscribe is fire-and-forget (no SYS_REQUEST/rid), so it is byte-identical to the
        # unsubscribe below except for SYS_CMD.
        b  = M2.encode_u32_array(M2.SYS_TO, OM_TO) + M2.encode_u32_array(M2.SYS_FROM, [0, src])
        b += bytes.fromhex("1600fea8") + struct.pack("<H", 1) + struct.pack("<H", len(elem)) + elem + bytes.fromhex("1700ff01")
        b += bytes.fromhex("0700ff08") + struct.pack("<I", OM_SUBSCRIBE) + bytes.fromhex("0c00fe08") + struct.pack("<I", 0x10000005) + bytes.fromhex("1200ff08") + struct.pack("<I", WINDOW)
        state = {"remaining": WINDOW}
        def on_msg(raw):
            collect(raw)
            n = objcount(raw)
            if n > 0:
                state["remaining"] -= n
                if state["remaining"] < REARM_BELOW:
                    self._om_rearm(src, WINDOW - state["remaining"])   # refill: grant = 1000 - remaining
                    state["remaining"] = WINDOW
            return n > 0
        c._encrypt_and_send(b"M2" + b)
        col.collect(lambda to: (c._receive_and_decrypt(timeout=to) or []), on_msg)
        # Unsubscribe: the subscribe body with SYS_CMD = 0xfe0013 (the router matches the
        # subscription by its query fields). Frees the router-side subscriber. Fire-and-forget.
        ub  = M2.encode_u32_array(M2.SYS_TO, OM_TO) + M2.encode_u32_array(M2.SYS_FROM, [0, src])
        ub += bytes.fromhex("1600fea8") + struct.pack("<H", 1) + struct.pack("<H", len(elem)) + elem + bytes.fromhex("1700ff01")
        ub += bytes.fromhex("0700ff08") + struct.pack("<I", OM_UNSUBSCRIBE) + bytes.fromhex("0c00fe08") + struct.pack("<I", 0x10000005) + bytes.fromhex("1200ff08") + struct.pack("<I", WINDOW)
        try: c._encrypt_and_send(b"M2" + ub)
        except Exception: pass
        seen = {}; out = []
        for bb in elems:
            pr = M2Parser.parse(bb); nm = pr.get(0x1)
            if not (nm and nm[0] == "string" and nm[1] and "proxy" not in nm[1]): continue
            name = nm[1]
            if name in seen: continue
            seen[name] = 1
            sz = pr.get(0x0e) or pr.get(0x02); lm = pr.get(0x04); ty = pr.get(0x03); de = pr.get(0x07)
            out.append({"name": name, "size": sz[1] if sz else None, "type": ty[1] if ty else None,
                        "is_dir": bool(ty and ty[1] == 5), "last_modified": lm[1] if lm else None,
                        "desc": de[1] if de else ""})
        return out


# ============================================================================
# Command-line interface -- run this file directly (one session per command)
# ============================================================================

def _human(n):
    if n is None:
        return "?"
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return "%d%s" % (n, unit) if unit == "B" else "%.1f%s" % (n, unit)
        n /= 1024
    return "%.1fT" % n


def _cli():
    import argparse, getpass, os, datetime
    ap = argparse.ArgumentParser(
        prog="winbox_file_client.py",
        description="MikroTik WinBox file client. One session per command.")
    ap.add_argument("host")
    ap.add_argument("-u", "--user", required=True)
    ap.add_argument("-p", "--password", default=None, help="prompted securely if omitted")
    ap.add_argument("--port", type=int, default=8291)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("ls", help="list a directory (root if no path)"); s.add_argument("path", nargs="?", default="")
    s = sub.add_parser("get", help="download a file"); s.add_argument("remote"); s.add_argument("local", nargs="?")
    s = sub.add_parser("put", help="upload a file"); s.add_argument("local"); s.add_argument("remote", nargs="?")
    s = sub.add_parser("mkdir", help="create a directory"); s.add_argument("name"); s.add_argument("-P", "--parent", default="")
    s = sub.add_parser("rename", help="rename"); s.add_argument("old"); s.add_argument("new")
    s = sub.add_parser("move", help="move into a directory"); s.add_argument("name"); s.add_argument("destdir")
    s = sub.add_parser("rm", help="delete a file or directory"); s.add_argument("name")
    a = ap.parse_args()
    pw = a.password if a.password is not None else getpass.getpass("Password for %s@%s: " % (a.user, a.host))
    fc = WinboxFileClient(a.host, a.port, a.user, pw).connect()
    try:
        if a.cmd == "ls":
            path = "" if a.path in (".", "", "/") else a.path
            for e in sorted(fc.list(path=path), key=lambda x: (not x["is_dir"], x["name"])):
                t = datetime.datetime.fromtimestamp(e["last_modified"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if e["last_modified"] else "-"
                print("%s %8s  %s  %s" % ("d" if e["is_dir"] else "-", _human(e["size"]), t, e["name"]))
        elif a.cmd == "get":
            data = fc.download(a.remote); out = a.local or os.path.basename(a.remote)
            open(out, "wb").write(data); print("downloaded %d bytes -> %s" % (len(data), out))
        elif a.cmd == "put":
            data = open(a.local, "rb").read(); remote = a.remote or os.path.basename(a.local)
            print("uploaded %d bytes -> %s" % (fc.upload(remote, data), remote))
        elif a.cmd == "mkdir":
            fc.mkdir(a.name, a.parent); print("mkdir %s%s OK" % ((a.parent + "/") if a.parent else "", a.name))
        elif a.cmd == "rename":
            fc.rename(a.old, a.new); print("renamed %s -> %s" % (a.old, a.new))
        elif a.cmd == "move":
            fc.move(a.name, a.destdir); print("moved %s -> %s/" % (a.name, a.destdir))
        elif a.cmd == "rm":
            fc.delete(a.name); print("deleted %s" % a.name)
    except WinboxFileError as e:
        print("ERROR %s" % e, file=sys.stderr); sys.exit(2)
    finally:
        fc.close()


if __name__ == "__main__":
    _cli()
