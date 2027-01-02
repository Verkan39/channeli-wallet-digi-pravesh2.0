#!/usr/bin/env sh
# Renders the logo PNGs used by the app, launcher icon and splash screen.
set -e
cd "$(dirname "$0")/.."
python3 src/make_logo.py
rsvg-convert -w 288 src/mark.svg -o mark.png
for n in app_icon adaptive_foreground monochrome splash splash_android12; do
  rsvg-convert src/$n.svg -o $n.png
done
