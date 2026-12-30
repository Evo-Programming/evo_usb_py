#!/usr/bin/env python3
"""Send Python scripts, OS images, and take screenshots on Evo

https://github.com/Evo-Programming/evo_usb_py

Uses Kermit file transfer protocol over the serial device exposed by the calculator.

Usage: python3 evo_usb.py <script.py> [varname]
       python3 evo_usb.py --screenshot [output.png] [mode]
       python3 evo_usb.py --send-file <file>... [auto|ram|archive]
       python3 evo_usb.py --send-files <file>... [auto|ram|archive]
       python3 evo_usb.py --get-file <name> [type] [output]
       python3 evo_usb.py --delete-file <name> [type]
       python3 evo_usb.py --send-csv-list <csv> <name> [ram|archive] [overwrite|no-overwrite]
       python3 evo_usb.py --send-csv-matrix <csv> <name> [ram|archive] [overwrite|no-overwrite]
       python3 evo_usb.py --send-os <os_bundle.83b2|84b2|84tb2>
       python3 evo_usb.py --extract-os <capture.pcapng> [output.bin]
       python3 evo_usb.py --get-info
       python3 evo_usb.py --reboot
       python3 evo_usb.py --break
       python3 evo_usb.py --list-files
       python3 evo_usb.py --dynamic-info
       python3 evo_usb.py --get-logs [output_dir]
       python3 evo_usb.py --exit-ptt
       python3 evo_usb.py --key <scancode> [scancode ...]
       python3 evo_usb.py --keys <scancode>[,<scancode>...]
"""

import csv
import glob
import os
import platform
import select
import socket
import struct
import sys
import time
import zipfile
import zlib


class TransportTimeout(TimeoutError):
    pass


class TransportError(OSError):
    pass


TRANSPORT_ERROR_EXCEPTIONS = (TransportError, OSError)
TRANSPORT_TIMEOUT_EXCEPTIONS = (TransportTimeout, TimeoutError)
TRANSFER_ERROR_EXCEPTIONS = (RuntimeError,) + TRANSPORT_ERROR_EXCEPTIONS

# --- Kermit encoding primitives ---

SOH, CR = 0x01, 0x0D
QCTL, REPT = 0x23, 0x7E

tochar = lambda x: x + 0x20
unchar = lambda x: x - 0x20
ctl = lambda x: x ^ 0x40


def _encode_byte(b):
    if b & 0x7F < 0x20 or b & 0x7F == 0x7F:
        return bytes([QCTL, ctl(b)])
    if b == QCTL:
        return bytes([QCTL, QCTL])
    if b == REPT:
        return bytes([QCTL, REPT])
    return bytes([b])


def _unctl(b):
    if (b & 0x7F) == 0x3F or (b & 0x60) == 0x40:
        return b ^ 0x40
    return b


def _decode_byte(data, i, control_quote=QCTL):
    if data[i] == control_quote and i + 1 < len(data):
        nxt = data[i + 1]
        return (_unctl(nxt), 2)
    return data[i], 1


def encode(data):
    out = bytearray()
    i = 0
    while i < len(data):
        run = 1
        while i + run < len(data) and data[i + run] == data[i] and run < 94:
            run += 1
        enc = _encode_byte(data[i])
        if run >= 3:
            out.append(REPT)
            out.append(tochar(run))
            out.extend(enc)
        else:
            out.extend(enc * run)
        i += run
    return bytes(out)


def decode(data, session=None):
    control_quote = session.control_quote if session is not None else QCTL
    binary_quote = session.binary_quote if session is not None else None
    repeat_quote = session.repeat_quote if session is not None else REPT
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] == repeat_quote and i + 2 < len(data):
            count = unchar(data[i + 1])
            i += 2
        else:
            count = 1
        high_bit = 0
        if binary_quote is not None and i < len(data) and data[i] == binary_quote:
            high_bit = 0x80
            i += 1
        if i >= len(data):
            break
        b, skip = _decode_byte(data, i, control_quote)
        i += skip
        out.extend([b | high_bit] * count)
    return bytes(out)


# --- Kermit packets ---


def _checksum(data):
    s = sum(data) & 0xFFFF
    return tochar((s + ((s >> 6) & 3)) & 0x3F)


def _checksum2(data):
    s = sum(data) & 0xFFFF
    return bytes([tochar((s >> 6) & 0x3F), tochar(s & 0x3F)])


def _crc16_kermit(data):
    crc = 0
    for b in data:
        q = (crc ^ b) & 0x0F
        crc = (crc >> 4) ^ (q * 0x1081)
        q = (crc ^ (b >> 4)) & 0x0F
        crc = (crc >> 4) ^ (q * 0x1081)
    return crc & 0xFFFF


def _checksum3(data):
    crc = _crc16_kermit(data)
    return bytes([
        tochar((crc >> 12) & 0x0F),
        tochar((crc >> 6) & 0x3F),
        tochar(crc & 0x3F),
    ])


def _block_check(data, check_type=1):
    if check_type == 1:
        return bytes([_checksum(data)])
    if check_type == 2:
        return _checksum2(data)
    if check_type == 3:
        return _checksum3(data)
    raise ValueError(f"unsupported Kermit check type {check_type}")


class KermitSession:
    def __init__(self):
        self.check_type = 1
        self.control_quote = QCTL
        self.binary_quote = None
        self.repeat_quote = REPT
        self.max_packet_len = 2040

    @property
    def data_chunk_size(self):
        return max(1, min(2000, self.max_packet_len - self.check_type - 8))

    def update_from_send_init(self, data):
        if len(data) > 5 and data[5] != 0x20:
            self.control_quote = data[5]
        if len(data) > 6 and data[6] not in (ord("Y"), ord("N"), 0x20):
            self.binary_quote = data[6]
        if len(data) > 7 and chr(data[7]) in "123":
            self.check_type = int(chr(data[7]))
        if len(data) > 8 and data[8] != 0x20:
            self.repeat_quote = data[8]
        if len(data) > 12:
            maxlx = unchar(data[11]) * 95 + unchar(data[12])
            if maxlx >= 60:
                self.max_packet_len = min(maxlx, 2040)


def make_packet(seq, pkt_type, data=b"", session=None, check_type=None):
    if check_type is None:
        check_type = session.check_type if session is not None else 1
    s, t = tochar(seq % 64), ord(pkt_type) if isinstance(pkt_type, str) else pkt_type
    n = len(data) + 2 + check_type  # SEQ + TYPE + data + CHECK
    if n <= 94:
        body = bytes([tochar(n), s, t]) + data
        return bytes([SOH]) + body + _block_check(body, check_type) + bytes([CR])
    dlen = len(data) + check_type
    hdr = bytes([tochar(0), s, t, tochar(dlen // 95), tochar(dlen % 95)])
    body = hdr + _block_check(hdr, 1) + data
    return bytes([SOH]) + body + _block_check(body, check_type) + bytes([CR])


def parse_packet(raw, session=None, check_type=None):
    # Native runtime diagnostics share the USB stream with Kermit replies.
    if raw.startswith(b"AT:EVO:") and SOH in raw:
        raw = raw[raw.index(SOH):]
    if check_type is None:
        check_type = session.check_type if session is not None else 1
    if len(raw) < 4 or raw[0] != SOH or raw[-1] != CR:
        raise ValueError(f"bad packet: {raw.hex()}")
    body = raw[1:-1]
    ext = body[0] == tochar(0)
    if len(body) < 3 + check_type:
        raise ValueError(f"short packet: {raw.hex()}")
    if ext:
        if len(body) < 6 + check_type:
            raise ValueError(f"short long packet: {raw.hex()}")
        if body[5] != _checksum(body[:5]):
            raise ValueError(f"bad long-packet header check: {raw.hex()}")
        checked, check = body[:-check_type], body[-check_type:]
        data = body[6:-check_type]
    else:
        checked, check = body[:-check_type], body[-check_type:]
        data = body[3:-check_type]
    if check != _block_check(checked, check_type):
        raise ValueError(f"bad packet check: {raw.hex()}")
    return unchar(body[1]), chr(body[2]), data


def xfr_result_message(code):
    status = "Error" if code != 0 else "OK"
    hint = ". Check naming/memory-location restrictions?" if code != 0 else ""
    message = XFR_RESULT_MESSAGES.get(code, f"{status}: {code}")
    return f"{message}{hint}"


# Kermit E packets carry a two-letter representation of the same transfer
# result enum used by binary responses.
XFR_RESULT_CODES_BY_WIRE = {
    "OK": 0,
    "ER": 1,
    "PM": 2,
    "NP": 3,
    "NM": 4,
    "FL": 5,
    "IN": 6,
    "NC": 7,
    "NF": 8,
    "CN": 9,
    "TO": 10,
    "DI": 11,
    "UN": 12,
    "NV": 13,
    "VE": 14,
    "DP": 15,
    "BZ": 16,
    "LB": 17,
    "WT": 18,
    "OW": 19,
    "OA": 20,
    "OM": 21,
    "QU": 22,
    "NR": 23,
    "DR": 24,
}


def xfr_wire_result_message(text):
    code = XFR_RESULT_CODES_BY_WIRE.get(text)
    if code is None:
        return "unknown transfer result code"
    return xfr_result_message(code)


def is_raw_transfer_error(text, codes):
    return any(f": {code} (" in text or text.endswith(f": {code}") for code in codes)


def transfer_error_text(data):
    text = data.decode("utf-8", errors="replace").strip()
    if text and all(c.isprintable() for c in text):
        for candidate in (text, text.split()[-1]):
            try:
                code = int(candidate, 0)
            except ValueError:
                continue
            message = xfr_result_message(code)
            return f"{text} ({message})" if message not in text else text
        if len(text) == 2 and text.isalpha():
            return f"{text} ({xfr_wire_result_message(text)})"
        return text

    if len(data) == 1:
        return xfr_result_message(data[0])
    if len(data) == 2:
        return xfr_result_message(int.from_bytes(data, "big"))
    if len(data) == 4:
        return xfr_result_message(int.from_bytes(data, "big"))
    return data.hex()


# --- Serial transport ---

TI_VID, EVO_PID = 0x0451, 0xE018
TIMEOUT = 5000

# MAXL=94 TIME=16 NPAD=0 PADC=NUL EOL=CR QCTL=# QBIN=Y CHKT=1 REPT=~ CAPAS=0x0E WINDO=2 MAXLX=2040
S_INIT = bytes.fromhex("7e3020402d2359317e2e22354d")

XFR_RESULT_MESSAGES = {
    -1: "Skipped",
    0: "Successful Transfer",
    1: "Unknown Error",
    2: "Error: PARAM",
    3: "Error: NOPORT",
    4: "Error: NOMEM",
    5: "Error: FLASH",
    6: "Error: INVALID",
    7: "Error: NOTFOUND_CLI",
    8: "Error: NOTFOUND_SRV",
    9: "Error: CANCEL",
    10: "Error: TIMEOUT",
    11: "Error: DISCONNECT",
    12: "Error: UNSUPPORTED_REQUEST",
    13: "Error: VERSION_TOO_NEW",
    14: "Error: VAR_EXISTS",
    15: "Error: INVALID_DATA_PAYLOAD",
    16: "Error: CALCULATOR_BUSY",
    17: "Error: LOW_BATT",
    18: "Error: WAIT_USER",
    19: "Error: USER_OVERWRITE",
    20: "Error: USER_OVERWRITE_ALL",
    21: "Error: USER_OMIT",
    22: "Error: USER_QUIT",
    23: "Error: USER_NOT_IN_RECEIVE",
    24: "Error: DEFRAG_INITIATED",
}


class PosixSerialConnection:
    def __init__(self, path, fd):
        self.path = path
        self.fd = fd
        self._rx = bytearray()

    def write(self, data, timeout=None):
        deadline = _deadline(timeout)
        view = memoryview(data)
        total = 0
        while total < len(data):
            remaining = _remaining(deadline)
            if remaining <= 0:
                raise TransportTimeout(f"serial write timed out on {self.path}")
            _, writable, _ = select.select([], [self.fd], [], remaining)
            if not writable:
                raise TransportTimeout(f"serial write timed out on {self.path}")
            try:
                total += os.write(self.fd, view[total:])
            except BlockingIOError:
                continue
            except OSError as e:
                raise TransportError(e.errno, f"{self.path}: {e.strerror}") from e
        return total

    def read(self, timeout=None):
        deadline = _deadline(timeout)
        while True:
            if CR in self._rx:
                idx = self._rx.index(CR) + 1
                pkt = bytes(self._rx[:idx])
                del self._rx[:idx]
                return pkt

            remaining = _remaining(deadline)
            if remaining <= 0:
                raise TransportTimeout(f"serial read timed out on {self.path}")
            readable, _, _ = select.select([self.fd], [], [], remaining)
            if not readable:
                raise TransportTimeout(f"serial read timed out on {self.path}")
            try:
                chunk = os.read(self.fd, 4096)
            except BlockingIOError:
                continue
            except OSError as e:
                raise TransportError(e.errno, f"{self.path}: {e.strerror}") from e
            if not chunk:
                continue
            self._rx.extend(chunk)

    def close(self):
        os.close(self.fd)


class PySerialConnection:
    def __init__(self, serial_module, port):
        self.serial_module = serial_module
        self.port = port
        self.path = port.port
        self._rx = bytearray()

    def write(self, data, timeout=None):
        old_timeout = self.port.write_timeout
        self.port.write_timeout = (timeout if timeout is not None else TIMEOUT) / 1000
        try:
            written = self.port.write(data)
            self.port.flush()
        except self.serial_module.SerialTimeoutException as e:
            raise TransportTimeout(f"serial write timed out on {self.path}") from e
        except self.serial_module.SerialException as e:
            raise TransportError(f"{self.path}: {e}") from e
        finally:
            self.port.write_timeout = old_timeout
        if written != len(data):
            raise TransportTimeout(f"serial write timed out on {self.path}")
        return written

    def read(self, timeout=None):
        old_timeout = self.port.timeout
        deadline = _deadline(timeout)
        try:
            while True:
                if CR in self._rx:
                    idx = self._rx.index(CR) + 1
                    pkt = bytes(self._rx[:idx])
                    del self._rx[:idx]
                    return pkt

                remaining = _remaining(deadline)
                if remaining <= 0:
                    raise TransportTimeout(f"serial read timed out on {self.path}")
                self.port.timeout = remaining
                try:
                    waiting = self.port.in_waiting
                    chunk = self.port.read(waiting if waiting else 1)
                except self.serial_module.SerialException as e:
                    raise TransportError(f"{self.path}: {e}") from e
                if not chunk:
                    raise TransportTimeout(f"serial read timed out on {self.path}")
                self._rx.extend(chunk)
        finally:
            self.port.timeout = old_timeout

    def close(self):
        try:
            self.port.close()
        except self.serial_module.SerialException as e:
            raise TransportError(f"{self.path}: {e}") from e


class TcpConnection:
    def __init__(self, endpoint):
        payload = endpoint[4:]
        if ":" in payload:
            host, port = payload.rsplit(":", 1)
        else:
            host, port = "127.0.0.1", payload
        self.path = f"tcp:{host}:{port}"
        self.sock = socket.create_connection(
            (host or "127.0.0.1", int(port)), TIMEOUT / 1000
        )
        self._rx = bytearray()

    def write(self, data, timeout=None):
        self.sock.settimeout((timeout if timeout is not None else TIMEOUT) / 1000)
        try:
            self.sock.sendall(data)
        except socket.timeout as e:
            raise TransportTimeout(f"socket write timed out on {self.path}") from e
        except OSError as e:
            raise TransportError(f"{self.path}: {e}") from e
        return len(data)

    def read(self, timeout=None):
        self.sock.settimeout((timeout if timeout is not None else TIMEOUT) / 1000)
        while True:
            if CR in self._rx:
                idx = self._rx.index(CR) + 1
                pkt = bytes(self._rx[:idx])
                del self._rx[:idx]
                return pkt
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout as e:
                raise TransportTimeout(f"socket read timed out on {self.path}") from e
            except OSError as e:
                raise TransportError(f"{self.path}: {e}") from e
            if not chunk:
                raise TransportError(f"socket closed on {self.path}")
            self._rx.extend(chunk)

    def close(self):
        self.sock.close()


def _deadline(timeout):
    return time.monotonic() + ((timeout if timeout is not None else TIMEOUT) / 1000)


def _remaining(deadline):
    return max(0, deadline - time.monotonic())


def _require_pyserial():
    try:
        import serial
        import serial.tools.list_ports
    except ModuleNotFoundError as e:
        if e.name == "serial":
            sys.exit(
                "pyserial is required for serial access on Windows.\n"
                "Install it with: py -m pip install pyserial"
            )
        raise
    return serial


def _serial_paths():
    configured = os.environ.get("EVO_USB_SERIAL")
    if configured:
        return [configured]
    if platform.system() == "Darwin":
        return sorted(glob.glob("/dev/cu.usbmodem*"))
    return sorted(
        glob.glob("/dev/serial/by-id/*Texas_Instruments*")
        + glob.glob("/dev/serial/by-id/*TI-84*")
        + glob.glob("/dev/ttyACM*")
        + glob.glob("/dev/ttyUSB*")
    )


def _pyserial_paths(serial_module):
    configured = os.environ.get("EVO_USB_SERIAL")
    if configured:
        return [configured]

    matches = []
    fallback = []
    for port in serial_module.tools.list_ports.comports():
        device = port.device
        fallback.append(device)
        text = " ".join(
            str(value)
            for value in (
                port.description,
                port.manufacturer,
                port.product,
                port.hwid,
            )
            if value
        )
        if (
            (getattr(port, "vid", None), getattr(port, "pid", None))
            == (TI_VID, EVO_PID)
            or "Texas Instruments" in text
            or "TI-84" in text
        ):
            matches.append(device)

    return matches or fallback


def _connect_pyserial():
    serial_module = _require_pyserial()
    paths = _pyserial_paths(serial_module)
    if not paths:
        raise RuntimeError("no Evo CDC serial device found; set EVO_USB_SERIAL=COMx")

    last_error = None
    for path in paths:
        try:
            port = serial_module.Serial(
                path,
                baudrate=115200,
                timeout=0,
                write_timeout=TIMEOUT / 1000,
            )
            port.reset_input_buffer()
            port.reset_output_buffer()
            return PySerialConnection(serial_module, port)
        except serial_module.SerialException as e:
            last_error = e

    detail = f": {last_error}" if last_error is not None else ""
    raise RuntimeError(f"could not open any Evo serial device{detail}")


def _connect_serial():
    configured = os.environ.get("EVO_USB_SERIAL", "")
    if configured.startswith("tcp:"):
        return TcpConnection(configured)

    if platform.system() == "Windows":
        return _connect_pyserial()

    import termios

    paths = _serial_paths()
    if not paths:
        raise RuntimeError("no Evo CDC serial device found")

    last_error = None
    for path in paths:
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                attrs = termios.tcgetattr(fd)
                attrs[0] = 0
                attrs[1] = 0
                attrs[2] = attrs[2] | termios.CLOCAL | termios.CREAD
                attrs[3] = 0
                attrs[6][termios.VMIN] = 0
                attrs[6][termios.VTIME] = 0
                attrs[4] = termios.B115200
                attrs[5] = termios.B115200
                termios.tcsetattr(fd, termios.TCSANOW, attrs)
                termios.tcflush(fd, termios.TCIOFLUSH)
            except Exception:
                os.close(fd)
                raise
            return PosixSerialConnection(path, fd)
        except OSError as e:
            last_error = e

    detail = f": {last_error}" if last_error is not None else ""
    raise RuntimeError(f"could not open any Evo serial device{detail}")


def connect():
    try:
        return _connect_serial()
    except RuntimeError as e:
        sys.exit(str(e))


def release(conn):
    try:
        conn.close()
    except TRANSPORT_ERROR_EXCEPTIONS:
        pass


def send_pkt(dev, seq, ptype, data=b"", timeout=TIMEOUT, session=None):
    pkt = make_packet(seq, ptype, data, session=session)
    for attempt in range(3):
        dev.write(pkt, timeout=timeout)
        _, rtype, rdata = parse_packet(bytes(dev.read(timeout=timeout)), session=session)
        if rtype == "Y":
            if ptype == "S" and session is not None:
                session.update_from_send_init(rdata)
            return rdata
        if rtype == "E":
            raise RuntimeError(f"calculator error on packet {ptype} seq {seq}: {transfer_error_text(rdata)}")
        # NAK — flush stale data and retry
        try:
            while True:
                dev.read(timeout=100)
        except Exception:
            pass
    raise RuntimeError(f"packet {ptype} seq {seq} NAK'd after 3 retries")


def recv_pkt(dev, session=None, timeout=TIMEOUT):
    return parse_packet(bytes(dev.read(timeout=timeout)), session=session)


def ack(dev, seq, data=b"", session=None, timeout=TIMEOUT):
    dev.write(make_packet(seq, "Y", data, session=session), timeout=timeout)


# --- Kermit file attributes ---


def file_attr(tag, value=""):
    v = value.encode() if isinstance(value, str) else value
    return tag.encode() + bytes([tochar(len(v))]) + v


def _png_chunk(kind, data):
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def save_rgb565_png(path, rgb565, width=320, height=240):
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            off = (y * width + x) * 2
            val = rgb565[off] | (rgb565[off + 1] << 8)
            rows.extend(
                (
                    ((val >> 11) & 0x1F) << 3,
                    ((val >> 5) & 0x3F) << 2,
                    (val & 0x1F) << 3,
                )
            )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(bytes(rows)))
        + _png_chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


# --- TI variable name encoding ---

EVO_CUSTOM_NAME_THETA = 0xE81A


def url_encode_name(name):
    out = []
    for word in evo_python_transfer_name_words(name):
        out.extend(f"%{b:02X}" for b in chr(word).encode("utf-8"))
    return "".join(out)


def url_encode_name_bytes(name_bytes):
    out = []
    for i in range(0, len(name_bytes), 2):
        if i + 1 >= len(name_bytes):
            break
        word = name_bytes[i] | (name_bytes[i + 1] << 8)
        if word == 0:
            break
        out.extend(f"%{b:02X}" for b in chr(word).encode("utf-8"))
    return "".join(out)


def token_encode_name(name):
    out = bytearray()
    for word in evo_python_transfer_name_words(name):
        out += struct.pack("<H", word)
    return bytes(out)


def evo_python_transfer_name_words(name):
    words = []
    for c in name.upper():
        if "A" <= c <= "Z":
            words.append(0xE800 + ord(c) - ord("A"))
        elif c == "_":
            words.append(0x0E400)
        elif c == "Θ":
            words.append(EVO_CUSTOM_NAME_THETA)
        elif "0" <= c <= "9":
            words.append(0xE401 + ord(c) - ord("0"))
        else:
            raise ValueError(f"unsupported Evo Python name character: {c!r}")
    return words


def is_valid_evo_python_name(name):
    return 1 <= len(name) <= 8 and all(
        ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c in "θΘ" or c == '_'
        for c in name
    )


def _token_words(name_bytes):
    words = []
    for i in range(0, len(name_bytes), 2):
        if i + 1 >= len(name_bytes):
            break
        word = name_bytes[i] | (name_bytes[i + 1] << 8)
        if word == 0:
            break
        words.append(word)
    return words


def _decode_custom_name(name_bytes):
    chars = []
    for word in _token_words(name_bytes):
        if 0xE800 <= word <= 0xE819:
            chars.append(chr(ord("A") + word - 0xE800))
        elif 0x0061 <= word <= 0x007A:
            chars.append(chr(word))
        elif 0x0041 <= word <= 0x005A:
            chars.append(chr(word))
        elif 0x0030 <= word <= 0x0039:
            chars.append(chr(word))
        elif 0xE401 <= word <= 0xE40A:
            chars.append(chr(ord("0") + word - 0xE401))
        elif word in (0x005F, 0xE400):
            chars.append("_")
        elif word == EVO_CUSTOM_NAME_THETA:
            chars.append("θ")
        else:
            return None
    return "".join(chars) if chars else None


COMMON_TOKEN_NAMES = {
    0: {**{0xE800 + i: chr(ord("A") + i) for i in range(26)}, 0xE81A: "theta"},
    1: {0xE830 + i: f"L{i + 1}" for i in range(6)},
    3: {0xE899: "GDB0", **{0xE890 + i: f"GDB{i + 1}" for i in range(9)}},
    4: {0xE889: "Pic0", **{0xE880 + i: f"Pic{i + 1}" for i in range(9)}},
    5: {0xE8B9: "Image0", **{0xE8B0 + i: f"Image{i + 1}" for i in range(9)}},
    6: {0xE820 + i: chr(ord("A") + i) for i in range(10)},
    10: {0xE8A9: "Str0", **{0xE8A0 + i: f"Str{i + 1}" for i in range(9)}},
    12: {0xE8BA: "Window"},
    13: {0xE8BB: "RclWindw"},
    14: {0xE8BC: "TblSet"},
}


# --- Minimal CBOR ---


def cbor_text(s):
    b = s.encode()
    n = len(b)
    if n < 24:
        hdr = bytes([0x60 | n])
    elif n < 256:
        hdr = bytes([0x78, n])
    else:
        hdr = b"\x79" + struct.pack(">H", n)
    return hdr + b


def cbor_uint(n):
    if n < 24:
        return bytes([n])
    if n < 256:
        return bytes([0x18, n])
    if n < 65536:
        return b"\x19" + struct.pack(">H", n)
    return b"\x1a" + struct.pack(">I", n)


def cbor_bytes(data):
    n = len(data)
    if n < 24:
        hdr = bytes([0x40 | n])
    elif n < 256:
        hdr = bytes([0x58, n])
    elif n < 65536:
        hdr = b"\x59" + struct.pack(">H", n)
    else:
        hdr = b"\x5a" + struct.pack(">I", n)
    return hdr + data


def _cbor_read_len(data, offset, addl):
    if addl < 24:
        return addl, offset
    if addl == 24:
        return data[offset], offset + 1
    if addl == 25:
        return struct.unpack(">H", data[offset : offset + 2])[0], offset + 2
    if addl == 26:
        return struct.unpack(">I", data[offset : offset + 4])[0], offset + 4
    if addl == 27:
        return struct.unpack(">Q", data[offset : offset + 8])[0], offset + 8
    if addl == 31:
        return None, offset
    raise ValueError(f"unsupported CBOR additional info {addl}")


def _cbor_decode(data, offset=0, reject_duplicate_keys=False):
    if offset >= len(data):
        raise ValueError("unexpected end of CBOR data")
    initial = data[offset]
    offset += 1
    major, addl = initial >> 5, initial & 0x1F

    if major == 0:
        return _cbor_read_len(data, offset, addl)
    if major == 1:
        value, offset = _cbor_read_len(data, offset, addl)
        return -1 - value, offset
    if major in (2, 3):
        length, offset = _cbor_read_len(data, offset, addl)
        chunks = []
        if length is None:
            while offset < len(data) and data[offset] != 0xFF:
                chunk, offset = _cbor_decode(data, offset, reject_duplicate_keys)
                chunks.append(chunk)
            offset += 1
            value = b"".join(chunks) if major == 2 else "".join(chunks)
            return value, offset
        value = data[offset : offset + length]
        offset += length
        if major == 3:
            value = value.decode("utf-8", errors="replace")
        return value, offset
    if major == 4:
        length, offset = _cbor_read_len(data, offset, addl)
        out = []
        if length is None:
            while offset < len(data) and data[offset] != 0xFF:
                value, offset = _cbor_decode(data, offset, reject_duplicate_keys)
                out.append(value)
            return out, offset + 1
        for _ in range(length):
            value, offset = _cbor_decode(data, offset, reject_duplicate_keys)
            out.append(value)
        return out, offset
    if major == 5:
        length, offset = _cbor_read_len(data, offset, addl)
        out = {}
        if length is None:
            while offset < len(data) and data[offset] != 0xFF:
                key, offset = _cbor_decode(data, offset, reject_duplicate_keys)
                value, offset = _cbor_decode(data, offset, reject_duplicate_keys)
                if reject_duplicate_keys and key in out:
                    raise ValueError("duplicate CBOR map key")
                out[key] = value
            return out, offset + 1
        for _ in range(length):
            key, offset = _cbor_decode(data, offset, reject_duplicate_keys)
            value, offset = _cbor_decode(data, offset, reject_duplicate_keys)
            if reject_duplicate_keys and key in out:
                raise ValueError("duplicate CBOR map key")
            out[key] = value
        return out, offset
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl in (22, 23):
            return None, offset
        if addl == 31:
            return None, offset
    raise ValueError(f"unsupported CBOR item 0x{initial:02x}")


def cbor_loads(data, reject_duplicate_keys=False):
    value, offset = _cbor_decode(data, reject_duplicate_keys=reject_duplicate_keys)
    if offset != len(data):
        raise ValueError("trailing CBOR data")
    return value


def evo_checksum(body):
    if len(body) < 3:
        return 0
    adjusted = len(body) - 3
    word_count = adjusted >> 1
    if adjusted & 1 and word_count > 0:
        word_count -= 1
    checksum = 0
    for i in range(word_count):
        checksum ^= body[i * 2] | (body[i * 2 + 1] << 8)
    return checksum & 0xFFFF


# --- TI AppVar + CBOR payload ---


def build_appvar(name, source):
    src = source.encode("utf-8")
    name_b = name.upper().encode("ascii")
    total = 18 + len(name_b) + len(src)
    hdr = struct.pack(
        "<4sIB3s", b"\x13\x01\x00\x00", total, len(name_b), b"\x00\x00\x00"
    )
    return (
        hdr
        + name_b
        + b"\x00"
        + struct.pack("<H", len(src))
        + b"\x00\x02"
        + src
        + b"\x00"
    )


def build_payload(name, source):
    appvar = build_appvar(name, source)
    tok = token_encode_name(name)
    cbor = bytearray(b"\xBF")
    cbor += cbor_text("metaData") + b"\xBF"
    cbor += cbor_text("type") + cbor_uint(15)
    cbor += cbor_text("version") + cbor_uint(1)
    cbor += cbor_text("name") + cbor_bytes(tok)
    cbor += b"\xFF"
    cbor += cbor_text("version") + cbor_uint(1)
    cbor += cbor_text("size") + cbor_uint(len(appvar))
    cbor += cbor_text("data") + cbor_bytes(appvar)
    cbor += b"\xFF"
    return bytes(cbor)


def build_ascii_data_payload(kind, name, ascii_text):
    data = ascii_text.encode("ascii")
    cbor = bytearray(b"\xBF")
    cbor += cbor_text("metaData") + b"\xBF"
    cbor += cbor_text("type") + cbor_uint(60)
    cbor += cbor_text("version") + cbor_uint(1)
    cbor += b"\xFF"
    cbor += cbor_text("type") + cbor_text(kind)
    cbor += cbor_text("version") + cbor_uint(1)
    cbor += cbor_text("name") + cbor_text(name)
    cbor += cbor_text("data") + cbor_bytes(data)
    cbor += b"\xFF"
    return bytes(cbor)


# --- Protocol flows ---


def send_file(path, varname="pyscript"):
    with open(path) as f:
        source = f.read()

    payload = build_payload(varname, source)
    url = f"hh01/xfr/var?name={url_encode_name(varname)}&type=15&memtarget=0&policy=1"
    attrs = file_attr('"', "B8") + file_attr("1", str(len(payload))) + file_attr("@")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0
        send_pkt(dev, seq, "S", S_INIT, session=session)
        seq += 1
        send_pkt(dev, seq, "F", url.encode(), session=session)
        seq += 1
        send_pkt(dev, seq, "A", attrs, session=session)
        seq += 1
        wire = encode(payload)
        for chunk in _split_element_aligned(wire, session.data_chunk_size):
            send_pkt(dev, seq, "D", chunk, session=session)
            seq += 1
        send_pkt(dev, seq, "Z", session=session)
        seq += 1
        send_pkt(dev, seq, "B", session=session)
        print(
            f"sent {path} -> '{varname}' ({len(source)}B source, {len(payload)}B payload)"
        )
    finally:
        release(dev)


def _screen_url(mode):
    if mode == 0:
        return "hh01/get/hh01/sys/screen"
    if mode == 1:
        return "hh01/get/hh01/inf/res?name=screencapture"
    if mode == 2:
        return "hh01/get/hh01/inf/res?name=screencapture&withcursor=1"
    raise ValueError("screen mode must be 0, 1, or 2")


def take_screenshot(output="screenshot.png", mode=0):
    raw = _get_request(_screen_url(mode))
    rgb565 = screen_rgb565_from_payload(raw)

    try:
        from PIL import Image

        img = Image.new("RGB", (320, 240))
        px = img.load()
        for y in range(240):
            for x in range(320):
                off = (y * 320 + x) * 2
                val = rgb565[off] | (rgb565[off + 1] << 8)
                r = ((val >> 11) & 0x1F) << 3
                g = ((val >> 5) & 0x3F) << 2
                b = (val & 0x1F) << 3
                px[x, y] = (r, g, b)
        img.save(output)
        print(f"screenshot saved to {output}")
    except ImportError:
        save_rgb565_png(output, rgb565)
        print(f"screenshot saved to {output}")


def screen_rgb565_from_payload(raw, width=320, height=240):
    parsed = cbor_loads(raw)
    rgb565 = parsed.get("data") if isinstance(parsed, dict) else None
    expected = width * height * 2
    if not isinstance(rgb565, bytes):
        raise ValueError("screen payload did not contain a CBOR data byte string")
    if len(rgb565) < expected:
        raise ValueError(f"screen payload is too short: {len(rgb565)} bytes, expected {expected}")
    return rgb565[:expected]


def _get_request(url):
    attrs = file_attr('"', "B8") + file_attr("1", "1") + file_attr("@")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0
        send_pkt(dev, seq, "S", S_INIT, session=session)
        seq += 1
        send_pkt(dev, seq, "F", url.encode(), session=session)
        seq += 1
        send_pkt(dev, seq, "A", attrs, session=session)
        seq += 1
        send_pkt(dev, seq, "D", b"\x68", session=session)
        seq += 1
        send_pkt(dev, seq, "Z", session=session)
        seq += 1
        send_pkt(dev, seq, "B", session=session)

        rseq, rtype, rdata = recv_pkt(dev, session=session)
        if rtype != "S":
            raise RuntimeError(f"expected S, got {rtype}")
        ack(dev, rseq, rdata, session=session)

        for expected in ("F", "A"):
            rseq, rtype, rdata = recv_pkt(dev, session=session)
            if rtype != expected:
                raise RuntimeError(f"expected {expected}, got {rtype}")
            ack(dev, rseq, session=session)

        chunks = []
        while True:
            rseq, rtype, rdata = recv_pkt(dev, session=session)
            ack(dev, rseq, session=session)
            if rtype == "Z":
                break
            chunks.append(rdata)

        rseq, rtype, rdata = recv_pkt(dev, session=session)
        if rtype == "B":
            ack(dev, rseq, session=session)

        return decode(b"".join(chunks), session=session)
    finally:
        release(dev)


def _put_request(url, payload, timeout=TIMEOUT, chunk_size=2000):
    wire = encode(payload)
    attrs = file_attr('"', "B8") + file_attr("1", str(len(payload))) + file_attr("@")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0
        send_pkt(dev, seq, "S", S_INIT, timeout=timeout, session=session)
        seq += 1
        send_pkt(dev, seq, "F", url.encode(), timeout=timeout, session=session)
        seq += 1
        send_pkt(dev, seq, "A", attrs, timeout=timeout, session=session)
        seq += 1
        wire_chunks = _split_element_aligned(wire, min(chunk_size, session.data_chunk_size))
        for chunk in wire_chunks:
            send_pkt(dev, seq, "D", chunk, timeout=timeout, session=session)
            seq += 1
        send_pkt(dev, seq, "Z", timeout=timeout, session=session)
        seq += 1
        send_pkt(dev, seq, "B", timeout=timeout, session=session)
    finally:
        release(dev)


def get_device_info():
    raw = _get_request("hh01/get/hh01/sys/attributes")
    return parse_cbor_info(raw)


def get_dynamic_info():
    raw = _get_request("hh01/get/hh01/inf/res?name=dynamicinfo")
    parsed = cbor_loads(raw)
    parsed.pop("metaData", None)
    return parsed


def list_files():
    raw = _get_request("hh01/get/hh01/inf/res?name=directory&gotohome=1")
    parsed = cbor_loads(raw)
    entries = []
    for item in parsed.get("data", []):
        name = directory_display_name(item)
        entries.append(
            {
                "name": name,
                "type": item.get("type", 0),
                "size": item.get("size", 0),
                "mem": item.get("mem", False),
            }
        )
    return entries


def directory_display_name(item):
    tok_name = item.get("tokName", b"")
    type_id = item.get("type")
    if isinstance(tok_name, bytes):
        words = _token_words(tok_name)
        if type_id in (2, 8, 9, 15, 18):
            custom = _decode_custom_name(tok_name)
            if custom:
                return custom
        if type_id == 1 and words and words[0] == 0xE836:
            custom = _decode_custom_name(tok_name[2:])
            if custom:
                return custom
        if len(words) == 1:
            table = COMMON_TOKEN_NAMES.get(type_id, {})
            if words[0] in table:
                return table[words[0]]
            word = words[0]
            if type_id == 7:
                if 0xE840 <= word <= 0xE849:
                    return f"Y{0 if word == 0xE849 else word - 0xE840 + 1}"
                if 0xE850 <= word <= 0xE85B:
                    idx = (word - 0xE850) // 2 + 1
                    return f"{'X' if (word - 0xE850) % 2 == 0 else 'Y'}{idx}T"
                if 0xE860 <= word <= 0xE865:
                    return f"r{word - 0xE860 + 1}"
                if 0xE870 <= word <= 0xE872:
                    return chr(ord("u") + word - 0xE870)

    name = item.get("dispName", tok_name)
    if isinstance(name, bytes):
        return name.decode("utf-8", errors="replace")
    return str(name)


EVO_TYPE_EXTENSIONS = {
    0: "8xn2",
    1: "8xl2",
    2: "8xp2",
    3: "8xd2",
    4: "8ci2",
    5: "8ca2",
    6: "8xm2",
    7: "8xy2",
    8: "8xv2",
    10: "8xs2",
    12: "8xw2",
    13: "8xz2",
    14: "8xt2",
    15: "8xpy2",
    18: "8mp2",
}


def _safe_filename(name):
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    return safe or "var"


def find_directory_entry(name, type_id=None):
    raw = _get_request("hh01/get/hh01/inf/res?name=directory&gotohome=1")
    entries = cbor_loads(raw).get("data", [])
    matches = []
    for item in entries:
        display = directory_display_name(item)
        requested = name.lower()
        candidates = {display.lower()}
        tok_name = item.get("tokName", b"")
        if isinstance(tok_name, bytes):
            custom = _decode_custom_name(tok_name)
            if custom:
                candidates.add(custom.lower())
            if item.get("type") == 1 and _token_words(tok_name)[:1] == [0xE836]:
                custom = _decode_custom_name(tok_name[2:])
                if custom:
                    candidates.add(custom.lower())
        if item.get("type") == 6 and display.startswith("[") and display.endswith("]"):
            candidates.add(display[1:-1].lower())
        if item.get("type") == 14 and display.lower() == "tblsetup":
            candidates.add("tblset")
        if requested not in candidates:
            continue
        if type_id is not None and item.get("type") != type_id:
            continue
        matches.append(item)

    if not matches:
        suffix = "" if type_id is None else f" type={type_id}"
        raise RuntimeError(f"variable '{name}'{suffix} not found")
    if len(matches) > 1:
        choices = ", ".join(f"type={item.get('type')}" for item in matches)
        raise RuntimeError(f"variable '{name}' is ambiguous; specify one of: {choices}")
    return matches[0]


def variable_resource_name(item):
    name = url_encode_name_bytes(item.get("tokName", b""))
    return f"var?name={name}&type={item.get('type', 0)}"


def get_variable(name, type_id=None, output=None):
    item = find_directory_entry(name, type_id)
    data = _get_request(f"hh01/get/hh01/xfr/{variable_resource_name(item)}")
    checksum = evo_checksum(data)
    data += bytes([checksum >> 8, checksum & 0xFF])
    display = directory_display_name(item)
    if output is None:
        ext = EVO_TYPE_EXTENSIONS.get(item.get("type"), "bin")
        output = f"{_safe_filename(display)}.{ext}"
    with open(output, "wb") as f:
        f.write(data)
    print(f"saved {display} type={item.get('type')} to {output} ({len(data)} bytes)")


def delete_variable(name, type_id=None):
    item = find_directory_entry(name, type_id)
    display = directory_display_name(item)
    _put_request(f"hh01/del/{variable_resource_name(item)}", b"\x00")
    print(f"deleted {display} type={item.get('type')}")


def evo_file_type(data):
    try:
        parsed = cbor_loads(data[:-2])
        return parsed.get("metaData", {}).get("type")
    except Exception:
        return None


def evo_python_module(data):
    """Recognize a checksummed Evo MPY object, not a type-15 source program."""
    try:
        if evo_checksum(data[:-2]) != int.from_bytes(data[-2:], "big"):
            return None
        obj = cbor_loads(data[:-2], reject_duplicate_keys=True)
        if obj["metaData"]["type"] not in (15, 18):
            return None
        payload = obj["data"]
        if obj["size"] != len(payload) or payload[:4] != b"\x13\x02\xd8\x20":
            return None
        end = int.from_bytes(payload[4:8], "little")
        if not 8 < end <= len(payload):
            return None
        offset, kinds = 8, []
        while offset < end:
            if end - offset < 5:
                return None
            size = int.from_bytes(payload[offset:offset + 3], "little")
            kind = payload[offset + 3]
            stop = offset + 4 + size
            if stop >= end or payload[stop] != 0:
                return None
            if kind == 2 and (size < 4 or payload[offset + 4:offset + 6] != b"M\x05"):
                return None
            kinds.append(kind)
            offset = stop + 1
        return obj if kinds in ([0, 2], [0, 1, 2]) else None
    except (ValueError, TypeError, KeyError, IndexError, RecursionError, struct.error):
        return None


def repackage_python_module(data):
    """Toggle the known 7.0/7.1 wrapper; preserve the entire data byte string.

    Return None for unfamiliar metadata rather than discard it. Bytes after
    the declared Python object are stored data, not a required trailer.
    """
    obj = evo_python_module(data)
    if obj is None:
        return None
    meta = obj["metaData"]
    if (set(obj) != {"metaData", "version", "size", "data"}
            or set(meta) - {"type", "version", "flags", "name"}
            or obj["version"] != 1 or meta.get("version") != 1):
        return None
    name = meta.get("name")
    if not isinstance(name, bytes) or not name or len(name) % 2:
        return None
    if name.endswith(b"\0\0"):
        name = name[:-2]
    if not name or any(name[i:i + 2] == b"\0\0" for i in range(0, len(name), 2)):
        return None
    payload = obj["data"]
    if meta["type"] == 15:
        if "flags" in meta:
            return None
        type_id, name = 18, name + b"\0\0"
    else:
        if meta.get("flags") != 1:
            return None
        type_id = 15
    body = b"\xbf" + cbor_text("metaData") + b"\xbf"
    body += cbor_text("type") + cbor_uint(type_id)
    body += cbor_text("version") + cbor_uint(1)
    if type_id == 18:
        body += cbor_text("flags") + cbor_uint(1)
    body += cbor_text("name") + cbor_bytes(name) + b"\xff"
    body += cbor_text("version") + cbor_uint(1)
    body += cbor_text("size") + cbor_uint(len(payload))
    body += cbor_text("data") + cbor_bytes(payload) + b"\xff"
    return body + evo_checksum(body).to_bytes(2, "big")


def evo_python_type_for_os(version):
    """7.0.x needs type 15; 7.1+ (including later majors) needs type 18."""
    if not isinstance(version, str):
        return None
    parts = version.split(".")
    if len(parts) != 4 or any(not p or not p.isascii() or not p.isdecimal()
                              or len(p) > 5 for p in parts):
        return None
    parts = tuple(map(int, parts))
    if max(parts) > 65535 or parts[0] < 7:
        return None
    return 15 if parts[:2] == (7, 0) else 18


def _put_var_file_to_target(path, data, archive):
    memtarget = 1 if archive else 0
    _put_request(f"hh01/xfr/var?memtarget={memtarget}&policy=1", data)
    loc = "Archive" if archive else "RAM"
    print(f"sent {path} ({len(data)} bytes) to {loc}")


def send_var_file(path, target="auto"):
    with open(path, "rb") as f:
        data = f.read()

    if isinstance(target, bool):
        target = "archive" if target else "ram"
    target = target.lower()
    if target not in ("auto", "ram", "archive"):
        raise ValueError("target must be auto, ram, or archive")

    var_type = evo_file_type(data)
    if var_type == 18 or evo_python_module(data) is not None:
        try:
            info = get_device_info()
        except (RuntimeError, OSError, ValueError) as error:
            if is_raw_transfer_error(str(error), ("CN", "QU")):
                raise
            info = {}
        desired_type = evo_python_type_for_os(info.get("pkg-version"))
        if desired_type is not None and desired_type != var_type:
            converted = repackage_python_module(data)
            if converted is not None:
                print(f"Repackaging bytecode as .{EVO_TYPE_EXTENSIONS[desired_type]} for Evo OS {info['pkg-version']}")
                data = converted
        # Both bytecode containers are Archive-only, even with an explicit RAM
        # target. A rejected wrapper gets just one retry in the other format.
        try:
            _put_var_file_to_target(path, data, archive=True)
        except RuntimeError as error:
            if not is_raw_transfer_error(str(error), ("DP",)):
                raise
            converted = repackage_python_module(data)
            if converted is None:
                raise
            extension = EVO_TYPE_EXTENSIONS[evo_file_type(converted)]
            print(f"Calculator rejected the bytecode wrapper (DP); retrying as .{extension} in Archive")
            _put_var_file_to_target(path, converted, archive=True)
        return

    if target == "ram":
        _put_var_file_to_target(path, data, archive=False)
        return
    if target == "archive":
        _put_var_file_to_target(path, data, archive=True)
        return

    if var_type in (4, 5):
        _put_var_file_to_target(path, data, archive=True)
        return

    try:
        _put_var_file_to_target(path, data, archive=False)
    except RuntimeError as e:
        # The firmware reports PARAM (PM) or INVALID_DATA_PAYLOAD (DP) for
        # some RAM target/payload combinations that it accepts in Archive.
        if not is_raw_transfer_error(str(e), ("PM", "DP")):
            raise
        try:
            get_device_info()
        except Exception:
            pass
        _put_var_file_to_target(path, data, archive=True)


def _parse_memory_target(target):
    if isinstance(target, bool):
        return target
    target = target.lower()
    if target == "ram":
        return False
    if target == "archive":
        return True
    raise ValueError("target must be ram or archive")


def _parse_overwrite(value):
    if isinstance(value, bool):
        return value
    value = value.lower()
    if value in ("overwrite", "yes", "true", "1"):
        return True
    if value in ("no-overwrite", "no", "false", "0"):
        return False
    raise ValueError("overwrite must be overwrite or no-overwrite")


def _ascii_number_text(text):
    text = text.strip()
    if text == "":
        text = "0"
    return text.replace("E", "@E").replace("e", "@E")


def _read_csv_rows(path):
    with open(path, newline="") as f:
        return [row for row in csv.reader(f) if row]


def csv_to_list_ascii(path):
    values = []
    for row in _read_csv_rows(path):
        values.extend(_ascii_number_text(cell) for cell in row)
    if not values:
        raise ValueError("CSV list data is empty")
    return "{" + ",".join(values) + "}"


def csv_to_matrix_ascii(path):
    rows = []
    width = None
    for row in _read_csv_rows(path):
        values = [_ascii_number_text(cell) for cell in row]
        if width is None:
            width = len(values)
        elif len(values) != width:
            raise ValueError("CSV matrix rows must have the same number of columns")
        rows.append("[" + ",".join(values) + "]")
    if not rows:
        raise ValueError("CSV matrix data is empty")
    return "[" + "".join(rows) + "]"


def normalize_ascii_list_name(name):
    if name in ("L1", "L2", "L3", "L4", "L5", "L6"):
        return name[1:]
    name = name.replace("Θ", "θ")
    first = name[:1]
    valid_first = first in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzθ"
    valid_rest = all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789θ" for c in name)
    if (
        len(name) <= 5
        and first
        and valid_first
        and valid_rest
    ):
        return name.replace("θ", "theta")
    raise ValueError("list name must be L1-L6 or a 1-5 character calculator list name")


def normalize_ascii_matrix_name(name):
    name = name.upper()
    if name in ("A", "B", "C", "D", "E", "F", "G", "H", "I", "J"):
        return name
    raise ValueError("matrix name must be A-J")


def send_ascii_data(kind, name, ascii_text, target="ram", overwrite=True):
    archive = _parse_memory_target(target)
    overwrite = _parse_overwrite(overwrite)
    payload = build_ascii_data_payload(kind, name, ascii_text)
    memtarget = 1 if archive else 0
    policy = 1 if overwrite else 0
    _put_request(f"hh01/xfr/var?memtarget={memtarget}&policy={policy}", payload)
    loc = "Archive" if archive else "RAM"
    print(f"sent {kind.lower()} {name} to {loc} ({len(ascii_text)} ASCII bytes)")


def send_csv_list(path, name, target="ram", overwrite=True):
    normalized = normalize_ascii_list_name(name)
    send_ascii_data("List", normalized, csv_to_list_ascii(path), target, overwrite)


def send_csv_matrix(path, name, target="ram", overwrite=True):
    normalized = normalize_ascii_matrix_name(name)
    send_ascii_data("Matrix", normalized, csv_to_matrix_ascii(path), target, overwrite)


def get_logs(output_dir="evo-logs"):
    os.makedirs(output_dir, exist_ok=True)
    outputs = [
        ("info.bin", "hh01/get/hh01/dbg/Get Event Info"),
        ("events.bin", "hh01/get/hh01/dbg/Get Events"),
    ]
    for filename, url in outputs:
        data = _get_request(url)
        path = os.path.join(output_dir, filename)
        with open(path, "wb") as f:
            f.write(data)
        print(f"saved {path} ({len(data)} bytes)")


def exit_ptt():
    _put_request("hh01/xfr/var?policy=4", b"x")
    print("exit PTT command sent")


def parse_cbor_info(data):
    info = {}
    i = 0
    if i >= len(data):
        return info
    count = data[i] & 0x1F
    i += 1
    for _ in range(count if count < 0x1F else 256):
        if i >= len(data):
            break
        klen = data[i] & 0x1F
        i += 1
        key = data[i : i + klen].decode("ascii", errors="replace")
        i += klen
        if i >= len(data):
            break
        vtype = data[i] >> 5
        vinfo = data[i] & 0x1F
        if vtype == 3:  # text
            i += 1
            val = data[i : i + vinfo].decode("ascii", errors="replace")
            i += vinfo
        elif vtype == 0:  # uint
            if vinfo < 24:
                val = vinfo
                i += 1
            elif vinfo == 24:
                val = data[i + 1]
                i += 2
            elif vinfo == 25:
                val = struct.unpack(">H", data[i + 1 : i + 3])[0]
                i += 3
            elif vinfo == 26:
                val = struct.unpack(">I", data[i + 1 : i + 5])[0]
                i += 5
            else:
                break
        elif vtype == 1:  # negative int
            if vinfo < 24:
                val = -(vinfo + 1)
                i += 1
            else:
                break
        else:
            break
        info[key] = val
    return info


OS_MAGIC = 0x96F3B83D

OS_PRODUCTS = {
    23: "TI-84 Evo",
    24: "TI-83 Evo",
    25: "TI-84 Evo-T",
}

OS_BUNDLE_PRODUCTS = {
    ".84b2": 23,
    ".83b2": 24,
    ".84tb2": 25,
}

OS_EXTRACTED_PACKAGE_PRODUCTS = {
    ".84pk2": 23,
    ".83pk2": 24,
    ".84tpk2": 25,
}

OS_SECTION_NAMES = {
    0x6B: "secure",
    0x41: "os_84",
    0x51: "os_83",
}

OS_APP_NAMES_BY_PRODUCT = {
    23: {
        0xB1: "Conic",
        0xB2: "Inequalz",
        0xB3: "PolyRoot",
        0xB4: "SysSolve",
        0xB5: "Python",
        0xB6: "Transfrm",
    },
    24: {
        0xB1: "Conic",
        0xB2: "EasyData",
        0xB3: "Inequalz",
        0xB4: "Periodic",
        0xB5: "PolyRoot",
        0xB6: "SysSolve",
        0xB7: "Python",
        0xB8: "Transfrm",
    },
    25: {
        0xB1: "Conic",
        0xB2: "Inequalz",
        0xB3: "PolyRoot",
        0xB4: "SysSolve",
        0xB5: "Python",
        0xB6: "Transfrm",
    },
}


def parse_os_header(data):
    if len(data) < 32:
        return None
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != OS_MAGIC:
        return None
    data_offset = struct.unpack_from("<H", data, 8)[0]
    section_type = struct.unpack_from("<H", data, 10)[0]
    data_size = struct.unpack_from("<I", data, 12)[0]
    ver_major = struct.unpack_from("<I", data, 20)[0]
    ver_build = struct.unpack_from("<I", data, 24)[0]
    return {
        "data_offset": data_offset,
        "section_type": section_type,
        "data_size": data_size,
        "version": f"{ver_major}.0.0.{ver_build}",
    }


def _parse_bundle_metadata(data):
    text = data.decode("utf-8", errors="replace")
    metadata = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        metadata[key.strip()] = value.strip()
    return metadata


def _read_os_bundle(path):
    package_name = os.path.basename(path)
    metadata = {}

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "METADATA" in names:
                metadata = _parse_bundle_metadata(zf.read("METADATA"))
            candidates = [
                name
                for name in names
                if not name.endswith("/")
                and os.path.basename(name) != "METADATA"
                and os.path.splitext(name.lower())[1] in OS_EXTRACTED_PACKAGE_PRODUCTS
            ]
            if not candidates:
                raise RuntimeError(f"no OS package found inside {path}")
            package_name = candidates[0]
            return zf.read(package_name), metadata, package_name

    with open(path, "rb") as f:
        return f.read(), metadata, package_name


def _infer_os_product(path, metadata, package_name):
    ext = os.path.splitext(path.lower())[1]
    if ext in OS_BUNDLE_PRODUCTS:
        return OS_BUNDLE_PRODUCTS[ext], f"{ext} bundle extension"

    metadata_prodnum = metadata.get("bundle_target_prodid")
    if metadata_prodnum:
        try:
            return int(metadata_prodnum, 0), "bundle metadata"
        except ValueError:
            pass

    for candidate in (package_name, path):
        ext = os.path.splitext(candidate.lower())[1]
        if ext in OS_EXTRACTED_PACKAGE_PRODUCTS:
            return OS_EXTRACTED_PACKAGE_PRODUCTS[ext], f"{ext} extracted package extension"

    raise RuntimeError(
        f"could not determine target calculator model from {path}; "
        "use a .84b2, .83b2, .84tb2 bundle or an extracted .84pk2, .83pk2, .84tpk2 package"
    )


def _product_name(prodnum):
    return OS_PRODUCTS.get(prodnum, f"unknown product {prodnum}")


def _connected_os_product():
    product = get_device_info().get("product")
    if product is None:
        return None, None

    text = str(product)
    try:
        prodnum = int(text.split("-", 1)[0], 0)
    except ValueError:
        return None, text
    return prodnum, text


def _warn_os_product_mismatch(expected_prodnum):
    try:
        actual_prodnum, product_text = _connected_os_product()
    except (Exception, SystemExit) as e:
        print(f"  warning: could not verify connected calculator product: {e}")
        return

    if actual_prodnum is None:
        print(f"  warning: could not parse connected calculator product: {product_text}")
        return

    if actual_prodnum != expected_prodnum:
        print(
            "  warning: OS package targets "
            f"{_product_name(expected_prodnum)} (prodnum {expected_prodnum}), "
            "but connected calculator reports "
            f"{_product_name(actual_prodnum)} (product {product_text})"
        )


def _infer_os_product_from_sections(sections):
    for section in sections:
        if section["section_type"] == 0x51:
            return 24
    return None


def _infer_os_product_from_url(url):
    if not url:
        return None
    marker = "prodnum="
    idx = url.find(marker)
    if idx == -1:
        return None
    value = url[idx + len(marker) :].split("&", 1)[0]
    try:
        return int(value, 0)
    except ValueError:
        return None


def _os_section_name(data, section, prodnum=None):
    section_type = section["section_type"]
    if section_type != 0x0C:
        return OS_SECTION_NAMES.get(section_type, f"0x{section_type:02x}")

    payload_offset = section["offset"] + section["data_offset"]
    if payload_offset >= len(data):
        return "app"

    app_id = data[payload_offset]
    app_name = OS_APP_NAMES_BY_PRODUCT.get(prodnum, {}).get(app_id)
    if app_name:
        return f"{app_name} app"
    return f"app 0x{app_id:02x}"


def extract_os_from_pcapng(pcapng_path, output_path=None):
    import subprocess

    result = subprocess.run(
        [
            "tshark",
            "-r",
            pcapng_path,
            "-Y",
            "usb.endpoint_address == 0x01",
            "-T",
            "fields",
            "-e",
            "usb.capdata",
        ],
        stdout=subprocess.PIPE,
        text=True,
        stderr=subprocess.DEVNULL,
    )
    buf = bytearray()
    s_count = 0
    d_payloads = []
    url = None
    for line in result.stdout.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        raw = bytes.fromhex(line.replace(":", ""))
        buf.extend(raw)
        while True:
            if SOH not in buf:
                break
            soh_idx = buf.index(SOH)
            cr_idx = -1
            for i in range(soh_idx + 3, len(buf)):
                if buf[i] == CR:
                    cr_idx = i
                    break
            if cr_idx == -1:
                break
            pkt_raw = bytes(buf[soh_idx : cr_idx + 1])
            buf = bytearray(buf[cr_idx + 1 :])
            body = pkt_raw[1:-1]
            ext = body[0] == tochar(0)
            ptype = chr(body[2])
            pdata = body[6:-1] if ext else body[3:-1]
            if ptype == "S":
                s_count += 1
            if s_count >= 2:
                if ptype == "F" and url is None:
                    url = pdata.decode("ascii", errors="replace")
                if ptype == "D":
                    d_payloads.append(pdata)

    if not d_payloads:
        sys.exit("no OS data found in pcapng")

    wire = b"".join(d_payloads)
    data = decode(wire)

    if output_path is None:
        _, sections, version = parse_os_bundle_data(data)
        output_path = f"os-{version}.bin"

    with open(output_path, "wb") as f:
        f.write(data)

    _, sections, version = parse_os_bundle_data(data)
    prodnum = _infer_os_product_from_url(url) or _infer_os_product_from_sections(sections)
    print(f"extracted {output_path} ({len(data)} bytes, v{version})")
    for i, s in enumerate(sections):
        tname = _os_section_name(data, s, prodnum)
        print(f"  [{i}] {tname}: {s['data_size']} bytes @ {s['offset']:#x}")
    if url:
        print(f"  url: {url}")


def parse_os_bundle_data(data):
    sections = []
    magic_bytes = struct.pack("<I", OS_MAGIC)
    off = 0
    while off < len(data):
        idx = data.find(magic_bytes, off)
        if idx == -1:
            break
        hdr = parse_os_header(data[idx:])
        if hdr:
            hdr["offset"] = idx
            sections.append(hdr)
        off = idx + 32

    version = sections[0]["version"] if sections else "0.0.0.0"
    for s in sections:
        if s["version"] > version:
            version = s["version"]

    return data, sections, version


def send_os(path):
    data, metadata, package_name = _read_os_bundle(path)
    data, sections, version = parse_os_bundle_data(data)
    prodnum, prodnum_source = _infer_os_product(path, metadata, package_name)

    print(f"OS bundle: {path}")
    if package_name != os.path.basename(path):
        print(f"  package: {package_name}")
    print(f"  size: {len(data)} bytes")
    print(f"  version: {version}")
    print(f"  target: {_product_name(prodnum)} (prodnum {prodnum}, {prodnum_source})")
    print(f"  sections: {len(sections)}")
    for i, s in enumerate(sections):
        tname = _os_section_name(data, s, prodnum)
        print(
            f"    [{i}] {tname}: {s['data_size']} bytes @ {s['offset']:#x}, v{s['version']}"
        )

    _warn_os_product_mismatch(prodnum)

    print("  encoding...", end="", flush=True)
    wire = encode(data)

    os_timeout = 30000
    url = f"hh01/upd/pkg?bundle=1&prodnum={prodnum}&version={version}"
    attrs = file_attr('"', "B8") + file_attr("1", str(len(data))) + file_attr("@")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0
        send_pkt(dev, seq, "S", S_INIT, timeout=os_timeout, session=session)
        seq += 1
        send_pkt(dev, seq, "F", url.encode(), timeout=os_timeout, session=session)
        seq += 1
        send_pkt(dev, seq, "A", attrs, timeout=os_timeout, session=session)
        seq += 1

        wire_chunks = _split_element_aligned(wire, session.data_chunk_size)
        total_encoded = sum(len(c) for c in wire_chunks)
        print(f" {total_encoded} bytes, {len(wire_chunks)} chunks")

        total_chunks = len(wire_chunks)
        for chunk_num, chunk in enumerate(wire_chunks, 1):
            if chunk_num % 200 == 0 or chunk_num == total_chunks:
                pct = chunk_num * 100 // total_chunks
                print(
                    f"\r  sending: {pct}% ({chunk_num}/{total_chunks})",
                    end="",
                    flush=True,
                )
            send_pkt(dev, seq, "D", chunk, timeout=os_timeout, session=session)
            seq += 1

        print()
        send_pkt(dev, seq, "Z", timeout=os_timeout, session=session)
        seq += 1
        try:
            send_pkt(dev, seq, "B", timeout=os_timeout, session=session)
        except TRANSFER_ERROR_EXCEPTIONS:
            pass
        print(f"sent OS bundle ({len(data)} bytes, {total_chunks} packets)")
    finally:
        release(dev)


def _split_element_aligned(wire, chunk_size=2000):
    chunks = []
    pos = 0
    chunk_start = 0
    while pos < len(wire):
        if wire[pos] == REPT and pos + 2 < len(wire):
            pos += 2
            if wire[pos] == QCTL and pos + 1 < len(wire):
                pos += 2
            else:
                pos += 1
        elif wire[pos] == QCTL and pos + 1 < len(wire):
            pos += 2
        else:
            pos += 1
        if pos - chunk_start >= chunk_size:
            chunks.append(wire[chunk_start:pos])
            chunk_start = pos
    if chunk_start < len(wire):
        chunks.append(wire[chunk_start : len(wire)])
    return chunks


def _sys_command(url):
    payload = b"\xf5"
    wire = encode(payload)
    attrs = file_attr('"', "B8") + file_attr("1", str(len(payload))) + file_attr("@")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0
        for ptype, data in [
            ("S", S_INIT),
            ("F", url.encode()),
            ("A", attrs),
            ("D", wire),
            ("Z", b""),
            ("B", b""),
        ]:
            pkt = make_packet(seq, ptype, data, session=session)
            dev.write(pkt, timeout=TIMEOUT)
            try:
                _, rtype, rdata = parse_packet(
                    bytes(dev.read(timeout=TIMEOUT)), session=session
                )
                if rtype == "E":
                    sys.exit(f"error response at {ptype} packet: {transfer_error_text(rdata)}")
                if ptype == "S" and rtype == "Y":
                    session.update_from_send_init(rdata)
            except TRANSPORT_TIMEOUT_EXCEPTIONS + TRANSPORT_ERROR_EXCEPTIONS:
                break
            seq += 1
    except TRANSPORT_ERROR_EXCEPTIONS:
        pass
    finally:
        try:
            release(dev)
        except Exception:
            pass


def reboot():
    _sys_command("hh01/sys/reboot")
    print("reboot command sent")


def send_break():
    _sys_command("hh01/sys/break")
    print("break sent")


def scancode_payload(sc):
    if sc < 0 or sc > 0xFF:
        raise ValueError("scancode must fit in one byte")
    if sc < 24:
        return bytes([0x9F, sc, 0xFF])
    return bytes([0x9F, 0x18, sc, 0xFF])


def send_scancode_packet(dev, session, seq, sc):
    payload = scancode_payload(sc)
    wire = encode(payload)
    attrs = file_attr('"', "B8") + file_attr("1", str(len(payload))) + file_attr("@")

    for ptype, data in [
        ("F", b"hh01/sys/scancode"),
        ("A", attrs),
        ("D", wire),
        ("Z", b""),
    ]:
        pkt = make_packet(seq, ptype, data, session=session)
        dev.write(pkt, timeout=TIMEOUT)
        _, rtype, rdata = parse_packet(bytes(dev.read(timeout=TIMEOUT)), session=session)
        if rtype == "E":
            raise RuntimeError(f"scancode {sc}: error at {ptype} packet: {transfer_error_text(rdata)}")
        seq += 1
    return seq


def send_scancodes(scancodes, delay=0.08):
    scancodes = list(scancodes)
    if not scancodes:
        raise ValueError("need at least one scancode")

    dev = connect()
    try:
        session = KermitSession()
        seq = 0

        pkt = make_packet(seq, "S", S_INIT, session=session)
        dev.write(pkt, timeout=TIMEOUT)
        _, rtype, rdata = parse_packet(bytes(dev.read(timeout=TIMEOUT)), session=session)
        if rtype == "E":
            raise RuntimeError(f"scancode sequence: error at S packet: {transfer_error_text(rdata)}")
        if rtype == "Y":
            session.update_from_send_init(rdata)
        seq += 1

        for sc in scancodes:
            seq = send_scancode_packet(dev, session, seq, sc)
            if delay:
                time.sleep(delay)

        pkt = make_packet(seq, "B", b"", session=session)
        dev.write(pkt, timeout=TIMEOUT)
        _, rtype, rdata = parse_packet(bytes(dev.read(timeout=TIMEOUT)), session=session)
        if rtype == "E":
            raise RuntimeError(f"scancode sequence: error at B packet: {transfer_error_text(rdata)}")
    finally:
        try:
            release(dev)
        except Exception:
            pass


def send_scancode(sc):
    send_scancodes([sc])


def parse_scancode_args(args):
    scancodes = []
    for arg in args:
        for part in arg.split(","):
            part = part.strip()
            if part:
                scancodes.append(int(part, 0))
    return scancodes


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__.strip())
    if sys.argv[1] == "--screenshot":
        output = sys.argv[2] if len(sys.argv) > 2 else "screenshot.png"
        mode = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
        if len(sys.argv) == 3 and sys.argv[2].isdigit():
            output, mode = "screenshot.png", int(sys.argv[2], 0)
        take_screenshot(output, mode)
    elif sys.argv[1] in ("--send-file", "--send-files"):
        paths = sys.argv[2:]
        if not paths:
            sys.exit(f"usage: evo_usb.py {sys.argv[1]} <file>... [auto|ram|archive]")
        target = "auto"
        if len(paths) > 1 and paths[-1].lower() in ("auto", "ram", "archive"):
            target = paths.pop().lower()
        # Catch missing paths and mistyped targets before sending any files.
        for path in paths:
            if not os.path.isfile(path):
                sys.exit(f"{sys.argv[1]}: not a file: {path}")
        for path in paths:
            try:
                send_var_file(path, target)
            except TRANSFER_ERROR_EXCEPTIONS as error:
                sys.exit(f"{sys.argv[1]}: {path}: {error}")
    elif sys.argv[1] == "--get-file":
        if len(sys.argv) < 3:
            sys.exit("usage: evo_usb.py --get-file <name> [type] [output]")
        type_id = int(sys.argv[3], 0) if len(sys.argv) > 3 else None
        output = sys.argv[4] if len(sys.argv) > 4 else None
        get_variable(sys.argv[2], type_id, output)
    elif sys.argv[1] == "--delete-file":
        if len(sys.argv) < 3:
            sys.exit("usage: evo_usb.py --delete-file <name> [type]")
        type_id = int(sys.argv[3], 0) if len(sys.argv) > 3 else None
        delete_variable(sys.argv[2], type_id)
    elif sys.argv[1] == "--send-csv-list":
        if len(sys.argv) < 4:
            sys.exit(
                "usage: evo_usb.py --send-csv-list <csv> <name> "
                "[ram|archive] [overwrite|no-overwrite]"
            )
        target = sys.argv[4] if len(sys.argv) > 4 else "ram"
        overwrite = sys.argv[5] if len(sys.argv) > 5 else "overwrite"
        send_csv_list(sys.argv[2], sys.argv[3], target, overwrite)
    elif sys.argv[1] == "--send-csv-matrix":
        if len(sys.argv) < 4:
            sys.exit(
                "usage: evo_usb.py --send-csv-matrix <csv> <name> "
                "[ram|archive] [overwrite|no-overwrite]"
            )
        target = sys.argv[4] if len(sys.argv) > 4 else "ram"
        overwrite = sys.argv[5] if len(sys.argv) > 5 else "overwrite"
        send_csv_matrix(sys.argv[2], sys.argv[3], target, overwrite)
    elif sys.argv[1] == "--send-os":
        if len(sys.argv) < 3:
            sys.exit("usage: evo_usb.py --send-os <os_bundle.83b2|84b2|84tb2>")
        send_os(sys.argv[2])
    elif sys.argv[1] == "--extract-os":
        if len(sys.argv) < 3:
            sys.exit("usage: evo_usb.py --extract-os <capture.pcapng> [output.bin]")
        output = sys.argv[3] if len(sys.argv) > 3 else None
        extract_os_from_pcapng(sys.argv[2], output)
    elif sys.argv[1] == "--get-info":
        info = get_device_info()
        for k, v in sorted(info.items()):
            print(f"  {k}: {v}")
    elif sys.argv[1] == "--reboot":
        reboot()
    elif sys.argv[1] == "--break":
        send_break()
    elif sys.argv[1] == "--list-files":
        for f in list_files():
            loc = "ARC" if f.get("mem") else "RAM"
            print(
                f"  {f['name']:20s} type={f.get('type',0):2d}  size={f.get('size',0):8d}  {loc}"
            )
    elif sys.argv[1] == "--dynamic-info":
        info = get_dynamic_info()
        for k, v in sorted(info.items()):
            print(f"  {k}: {v}")
    elif sys.argv[1] == "--get-logs":
        get_logs(sys.argv[2] if len(sys.argv) > 2 else "evo-logs")
    elif sys.argv[1] == "--exit-ptt":
        exit_ptt()
    elif sys.argv[1] in ("--key", "--keys"):
        if len(sys.argv) < 3:
            sys.exit("usage: evo_usb.py --key <scancode> [scancode ...]")
        send_scancodes(parse_scancode_args(sys.argv[2:]))
    else:
        name = sys.argv[2] if len(sys.argv) > 2 else "pyscript"
        if not is_valid_evo_python_name(name):
            sys.exit("varname: 1-8 letters/digits/theta")
        send_file(sys.argv[1], name)
