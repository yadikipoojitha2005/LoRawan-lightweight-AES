import ctypes
import os
import socket
import struct
import time

LIB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lorawan_crypto.so")
lib = ctypes.CDLL(LIB_PATH)
lib.lorawan_ctr_crypt.argtypes = [
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_uint32,
    ctypes.c_uint8,
    ctypes.c_uint32,
    ctypes.c_int,
    ctypes.POINTER(ctypes.c_uint8),
]

NODES = [
    {
        "name": "Node-1-Std-AES",
        "deveui": "1111111111111111",
        "devaddr": 0x01010101,
        "mode": 0,
        "fcnt_start": 1,
    },
    {
        "name": "Node-2-M-AES",
        "deveui": "2222222222222222",
        "devaddr": 0x02020202,
        "mode": 1,
        "fcnt_start": 6,
    },
    {
        "name": "Node-3-SeLPC-AES",
        "deveui": "3333333333333333",
        "devaddr": 0x03030303,
        "mode": 2,
        "fcnt_start": 11,
    },
]

APP_SKEY = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")
GW_EUI = bytes.fromhex("0102030405060708")
PAYLOAD_SIZES = [16, 32, 64, 128, 222]


def make_telemetry_payload(node_name: str, length: int) -> bytes:
    prefix = f"ERNET-TELEMETRY-{node_name}-"
    raw = prefix.encode("ascii")
    if len(raw) >= length:
        return raw[:length]
    pad = b"X" * (length - len(raw))
    return raw + pad


def encrypt_payload(payload: bytes, devaddr: int, fcnt: int, mode: int) -> bytes:
    in_buf = (ctypes.c_uint8 * len(payload))(*payload)
    out_buf = (ctypes.c_uint8 * len(payload))()
    key_buf = (ctypes.c_uint8 * 16)(*APP_SKEY)
    lib.lorawan_ctr_crypt(in_buf, len(payload), key_buf, devaddr, 0, fcnt, mode, out_buf)
    return bytes(out_buf)


def send_udp_heartbeat(sock: socket.socket) -> None:
    stat_json = (
        b'{"stat":{"time":"2026-11-30 06:00:00 GMT","rxnb":1,"rxok":1,'
        b'"rwfw":1,"ackr":100.0,"dwnb":0,"txnb":0}}'
    )
    pkt = b"\x02" + os.urandom(2) + b"\x00" + GW_EUI + stat_json
    sock.sendto(pkt, ("127.0.0.1", 1700))


def run_live_uplinks(send_udp: bool = False) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if send_udp else None
    if sock:
        send_udp_heartbeat(sock)

    for node in NODES:
        fcnt = node["fcnt_start"]
        for size in PAYLOAD_SIZES:
            plain = make_telemetry_payload(node["name"], size)
            t0 = time.perf_counter()
            cipher = encrypt_payload(plain, node["devaddr"], fcnt, node["mode"])
            dt_us = (time.perf_counter() - t0) * 1e6

            if sock:
                mhdr = bytes([0x40])
                fhdr = struct.pack("<IHB", node["devaddr"], fcnt, 0x00)
                fport = bytes([0x01])
                mic = os.urandom(4)
                phy_payload = mhdr + fhdr + fport + cipher + mic
                push_pkt = b"\x02" + os.urandom(2) + b"\x00" + GW_EUI + phy_payload
                sock.sendto(push_pkt, ("127.0.0.1", 1700))

            print(
                f"[UP] {node['name']:<16} | FCnt={fcnt:<2} | Len={size:>3}B | "
                f"Enc={dt_us:>5.1f}us | Hex={cipher[:8].hex()}..."
            )
            fcnt += 1

    if sock:
        sock.close()


if __name__ == "__main__":
    run_live_uplinks(send_udp=False)
