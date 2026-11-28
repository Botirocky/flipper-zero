#!/bin/sh
ITT=$(cd "$(dirname "$0")" && pwd)
[ -d "$ITT/pb" ] || "$ITT/proto_gen.sh"
exec uv run -q --with protobuf --with pyserial python3 "$ITT/flip.py" "$@"
