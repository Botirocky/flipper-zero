#!/bin/sh
set -e
FW=${FW:-$HOME/Momentum-Firmware}
ITT=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$ITT/pb"
uv run -q --with grpcio-tools --with protobuf python3 -m grpc_tools.protoc -I "$FW/assets/protobuf" --python_out="$ITT/pb" "$FW"/assets/protobuf/*.proto
echo "kesz: $ITT/pb"
