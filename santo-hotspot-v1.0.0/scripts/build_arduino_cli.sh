#!/usr/bin/env bash
set -euo pipefail
# Reproducible arduino-cli build for SANTO HOTSPOT v1.0.0 (ESP32-S3 N16R8)
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

python3 scripts/compress_web.py
python3 scripts/verify_project.py

if ! command -v arduino-cli >/dev/null 2>&1; then
  echo "arduino-cli not found. Install it or build with PlatformIO (pio run)."
  exit 1
fi

# Note: sketch.yaml pins esp32:esp32 (3.3.12) and ArduinoJson (7.4.3)
arduino-cli compile \
  --profile santo-s3-n16r8 \
  --build-property "compiler.cpp.extra_flags=-DARDUINO_INO_BUILD -DENABLE_LWIP_L2_FILTER=1 -DTLS_ALLOW_INSECURE_DEV=0" \
  "$ROOT_DIR"
