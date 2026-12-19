#!/usr/bin/env bash
# Download the small local LLM used by the Air Watch controller.
# Usage: bash bin/get-model.sh [target_dir]
set -euo pipefail

TARGET_DIR="${1:-/var/lib/airwatch/models}"
FILE="SmolLM2-135M-Instruct-Q4_K_M.gguf"
URL="https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/resolve/main/${FILE}"
TARGET="$TARGET_DIR/$FILE"

mkdir -p "$TARGET_DIR"
if [[ -s "$TARGET" ]]; then
  echo "Model already exists: $TARGET"
  exit 0
fi
echo "Downloading $FILE (about 105 MB) to $TARGET ..."
if command -v curl >/dev/null 2>&1; then
  curl -L --fail --retry 3 -o "$TARGET.part" "$URL"
else
  wget -O "$TARGET.part" "$URL"
fi
mv "$TARGET.part" "$TARGET"
echo "Model ready: $TARGET"
echo "If your config uses a different ai.model_path, update it in /etc/airwatch/config.toml."
