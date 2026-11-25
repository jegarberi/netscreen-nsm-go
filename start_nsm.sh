#!/usr/bin/env bash
# Start the NSM dev server on all NSP ports the original software uses.
# Usage: ./start_nsm.sh [extra nsm_server.py args, e.g. --serial S --otp O]
cd "$(dirname "$0")" || exit 1
PORTS="${NSM_PORTS:-15400,15401,15402,15403,15404}"
exec python3 nsm_server.py --ports "$PORTS" "$@"
