import ast
import ctypes
import ipaddress
from pathlib import Path
import re
import struct
import sys


def ip_packet(version, protocol, payload):
    if version == 4:
        src = ipaddress.IPv4Address("192.0.2.1").packed
        dst = ipaddress.IPv4Address("192.0.2.2").packed
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0,
                           0, 64, protocol, 0, src, dst) + payload
    src = ipaddress.IPv6Address("2001:db8::1").packed
    dst = ipaddress.IPv6Address("2001:db8::2").packed
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload),
                       protocol, 64, src, dst) + payload


def udp(port, payload):
    return struct.pack("!HHHH", 62000, port, len(payload) + 8, 0) + payload


def main(dll_path):
    dll = ctypes.WinDLL(str(Path(dll_path).resolve(strict=True)))
    compile_filter = dll.WinDivertHelperCompileFilter
    compile_filter.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p,
                               ctypes.c_uint, ctypes.POINTER(ctypes.c_char_p),
                               ctypes.POINTER(ctypes.c_uint)]
    compile_filter.restype = ctypes.c_int
    evaluate = dll.WinDivertHelperEvalFilter
    evaluate.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint,
                         ctypes.c_void_p]
    evaluate.restype = ctypes.c_int

    capture = (Path(__file__).resolve().parents[2] /
               "src/plugin/kernel-wintun/kernel_wintun_capture.c").read_text(
                   encoding="utf-8")
    udp_format = re.search(r'FILTER_ESP_IN_UDP\s*=\s*(.*?);', capture, re.S)[1]
    udp_filter = "".join(ast.literal_eval(s) for s in re.findall(r'"[^"]+"', udp_format))
    combined = re.search(r'snprintf\(filter, sizeof\(filter\), ("[^"]+")', capture)[1]
    udp_spec = (udp_filter % 5400).encode("ascii")
    spec = (ast.literal_eval(combined) % udp_spec.decode("ascii")).encode("ascii")
    error, position = ctypes.c_char_p(), ctypes.c_uint()
    obj = ctypes.create_string_buffer(4096)
    if not compile_filter(spec, 0, obj, len(obj), ctypes.byref(error),
                          ctypes.byref(position)):
        raise RuntimeError(f"WinDivert filter error at {position.value}: {error.value!r}")

    esp = struct.pack("!II", 0x01020304, 1)
    extension = bytes([50, 0, 0, 0, 0, 0, 0, 0])
    cases = [
        ("IPv4 UDP ESP", 4, 17, udp(5400, esp), False, True),
        ("IPv6 UDP ESP", 6, 17, udp(5400, esp), False, True),
        ("native IPv6", 6, 50, esp, False, True),
        ("native IPv6 after a destination options header", 6, 60,
         extension + esp, False, True),
        ("native IPv4", 4, 50, esp, False, False),
        ("outbound native IPv6", 6, 50, esp, True, False),
        ("IKE Non-ESP Marker", 6, 17, udp(5400, bytes(4) + esp), False, False),
        ("NAT keepalive", 4, 17, udp(5400, b"\xff"), False, False),
        ("truncated UDP ESP header", 4, 17, udp(5400, esp[:7]), False, False),
        ("IKE port 500", 6, 17, udp(500, esp), False, False),
        ("unrelated UDP port", 6, 17, udp(4500, esp), False, False),
    ]
    for label, version, protocol, payload, outbound, expected in cases:
        flags = ((1 << 20) if version == 6 else 0) | ((1 << 17) if outbound else 0)
        # WINDIVERT_ADDRESS stores timestamp and flags as its first two words.
        address = ctypes.create_string_buffer(struct.pack("<QQ", 0, flags) + bytes(64))
        packet = ip_packet(version, protocol, payload)
        actual = bool(evaluate(spec, packet, len(packet), address))
        if actual != expected:
            raise AssertionError(f"{label}: expected {expected}, got {actual}")
        udp_only = bool(evaluate(udp_spec, packet, len(packet), address))
        if udp_only != (expected and protocol == 17):
            raise AssertionError(f"{label}: unexpected UDP-only result {udp_only}")
        print(f"PASS {label} (combined and UDP-only filters)")


if __name__ == "__main__":
    main(sys.argv[1])
