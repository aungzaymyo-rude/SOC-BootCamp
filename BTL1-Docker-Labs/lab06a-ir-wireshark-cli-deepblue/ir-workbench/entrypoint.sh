#!/bin/bash
set -e
python3 /lab/generate_ir_pcaps.py

if [ ! -d "/evidence/DeepBlueCLI" ]; then
    echo "[+] Cloning official SANS DeepBlueCLI (includes sample .evtx files for Windows PowerShell)..."
    git clone --depth 1 https://github.com/sans-blue-team/DeepBlueCLI.git /evidence/DeepBlueCLI || echo "[!] Offline mode: clone https://github.com/sans-blue-team/DeepBlueCLI manually when online."
fi

echo "[+] Lab 06a IR evidence ready in ./evidence/"
tail -f /dev/null
