#!/bin/sh
# install moaaz_hack so the command works from anywhere
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
chmod +x "$DIR/moaaz_hack.py" 2>/dev/null || true
for d in "$PREFIX/bin" /usr/local/bin "$HOME/.local/bin" "$HOME/bin"; do
    [ -n "$d" ] || continue
    mkdir -p "$d" 2>/dev/null || continue
    if [ -w "$d" ]; then
        ln -sf "$DIR/moaaz_hack.py" "$d/moaaz_hack"
        echo "installed: $d/moaaz_hack"
        echo "try:       moaaz_hack 127.0.0.1:8000"
        exit 0
    fi
done
echo "no writable bin dir found. run it directly:"
echo "  python3 $DIR/moaaz_hack.py 127.0.0.1:8000"
