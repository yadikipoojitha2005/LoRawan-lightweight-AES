import base64
import ctypes
import json
import os
import paho.mqtt.client as mqtt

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

APP_SKEY = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")

DEVEUI_MAP = {
    "1111111111111111": ("Node-1-Std-AES", 0x01010101, 0),
    "2222222222222222": ("Node-2-M-AES", 0x02020202, 1),
    "3333333333333333": ("Node-3-SeLPC-AES", 0x03030303, 2),
}


def ctr_pass(data: bytes, devaddr: int, fcnt: int, mode: int) -> bytes:
    in_buf = (ctypes.c_uint8 * len(data))(*data)
    out_buf = (ctypes.c_uint8 * len(data))()
    key_buf = (ctypes.c_uint8 * 16)(*APP_SKEY)
    lib.lorawan_ctr_crypt(in_buf, len(data), key_buf, devaddr, 0, fcnt, mode, out_buf)
    return bytes(out_buf)


def recover_plaintext(b64_data: str, deveui: str, fcnt: int) -> tuple[str, bytes]:
    name, devaddr, mode = DEVEUI_MAP.get(deveui, ("Unknown-Node", 0x01010101, 0))
    app_out = base64.b64decode(b64_data)
    if mode == 0:
        ota_cipher = ctr_pass(app_out, devaddr, fcnt, 0)
        plain_bytes = app_out
    else:
        ota_cipher = ctr_pass(app_out, devaddr, fcnt, 0)
        plain_bytes = ctr_pass(ota_cipher, devaddr, fcnt, mode)
    return name, ota_cipher, plain_bytes


def on_message(client, userdata, msg):
    event = json.loads(msg.payload.decode("utf-8"))
    if "data" not in event:
        return
    deveui = event.get("deviceInfo", {}).get("devEui", "")
    fcnt = int(event.get("fCnt", 0))
    name, ota_cipher, plain_bytes = recover_plaintext(event["data"], deveui, fcnt)
    recovered = plain_bytes.decode("ascii", errors="replace")
    print(f"[RX] {name} | FCnt={fcnt} | OTA={ota_cipher[:8].hex()}... | Plain='{recovered[:48]}'")


def main():
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    client.on_message = on_message
    client.connect("localhost", 1883, 60)
    client.subscribe("application/+/device/+/event/up")
    print("[+] Subscribed to ChirpStack MQTT uplinks on localhost:1883...")
    client.loop_forever()


if __name__ == "__main__":
    main()
