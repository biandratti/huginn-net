#!/usr/bin/env bash
#
# Send the packets of Ethernet pcap files through an interface, slowly. Used by demo.tape. Needs socat.
#
# Usage: demo-traffic.sh <interface> <file.pcap>...
set -euo pipefail

interface=$1
shift

for file in "$@"; do
  if [ "$(od -An -tx4 -N4 "$file")$(od -An -tu4 -j20 -N4 "$file" | tr -s ' ')" != " a1b2c3d4 1" ]; then
    echo "$file: not an Ethernet pcap file" >&2
    exit 1
  fi
  size=$(stat -c %s "$file")
  offset=24
  while [ "$offset" -lt "$size" ]; do
    length=$(od -An -tu4 -j$((offset + 8)) -N4 "$file")
    offset=$((offset + 16))
    dd if="$file" bs=64K iflag=skip_bytes,count_bytes skip="$offset" count=$((length)) status=none |
      socat -u -b 65536 STDIN "INTERFACE:$interface"
    offset=$((offset + length))
    sleep 0.01
  done
  sleep 0.7
done
