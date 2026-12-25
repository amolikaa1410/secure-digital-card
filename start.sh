#!/bin/sh
# Sets up the app the first time, then starts it. Run with: sh start.sh
set -e
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
echo "The app opens in your browser at http://127.0.0.1:5050. Press Control+C here to stop."
# On a Mac, open the page once the app has had time to start.
if command -v open >/dev/null; then
  (sleep 2; open http://127.0.0.1:5050) &
fi
exec .venv/bin/python app.py
