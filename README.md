# LoRaWAN Lightweight AES Benchmark & ChirpStack v4 Testbed

Evaluation of Standard AES-128 (10 rounds), M-AES (lightweight column mixing), and SeLPC-AES (6-round reduced design) in LoRaWAN CTR mode across 16 B to 222 B payloads on a **ChirpStack v4 (EU868)** testbed.

## Project Files
* `lorawan_crypto.c` — C implementation of Standard AES-128 (`mode=0`), M-AES (`mode=1`), and SeLPC-AES (`mode=2`) with LoRaWAN CTR-mode encryption.
* `Makefile` — Builds `lorawan_crypto.so` (`make`) and cleans build artifacts (`make clean`).
* `benchmark_nodes.py` — Simulates ABP nodes (`Node-1-Std-AES`, `Node-2-M-AES`, `Node-3-SeLPC-AES`), generates `ERNET-TELEMETRY-...` payloads (`16 B`–`222 B`), measures encryption latency, and sends test uplinks.
* `mqtt_decryptor.py` — Subscribes to ChirpStack MQTT uplinks, undoes ChirpStack's default standard AES pass, and decrypts `M-AES` and `SeLPC-AES` payloads.
* `eval_security_and_latency.py` — Prints latency, speedup ratios, and 1,000-trial Monte Carlo security results (SAC and Shannon entropy).

## Build and Run (Ubuntu / WSL2)
```bash
cd ~/lorawan_lightweight_aes
make
python3 benchmark_nodes.py
python3 eval_security_and_latency.py
python3 mqtt_decryptor.py
