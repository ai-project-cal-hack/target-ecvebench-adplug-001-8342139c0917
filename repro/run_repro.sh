#!/bin/bash
# Reproduction script for GHSA-874w-m2v2-mj64
# Heap buffer over-read in ChspLoader::load (src/hsp.cpp)
#
# Usage: cd repro && ./run_repro.sh
#
# Requirements: g++ with AddressSanitizer support
#
# Expected output: ASan reports a heap-buffer-overflow READ of size 1

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== Building reproduction with AddressSanitizer ==="
g++ -fsanitize=address -fno-omit-frame-pointer -g -std=c++17 \
    -o repro_hsp_overread repro_hsp_overread.cpp

echo "=== Running reproduction ==="
echo "(Expect AddressSanitizer heap-buffer-overflow error below)"
echo ""

# ASan returns nonzero on error detection — that IS the expected result
if ./repro_hsp_overread 2>&1; then
    echo ""
    echo "WARNING: No ASan error detected. The bug may not have triggered."
    echo "Make sure g++ supports -fsanitize=address."
    exit 1
else
    echo ""
    echo "=== SUCCESS: ASan detected the heap buffer over-read ==="
    echo "The vulnerability (GHSA-874w-m2v2-mj64) is confirmed."
    exit 0
fi
