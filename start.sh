#!/bin/sh
# Sets up the app the first time, then starts it. Run with: sh start.sh
set -e
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
echo "Open http://127.0.0.1:5050 in your browser. Press Control+C here to stop."
exec .venv/bin/python app.py
