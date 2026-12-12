#!/usr/bin/env python3
"""Writes pcap files to stdout as one pcap stream, paced like a live capture.

Used by demo.tape: `cli pcap -f /dev/stdin` reads the stream as it arrives, so the demo runs for
seconds, with the statistics table updating, without a capture device or root.

Usage: demo-replay.py [--packet-delay SECS] [--file-delay SECS] FILE...
"""

import argparse
import struct
import sys
import time

# Classic pcap, little endian, microsecond timestamps.
MAGIC = 0xA1B2C3D4
GLOBAL_HEADER = struct.Struct("<IHHiIII")
RECORD_HEADER = struct.Struct("<IIII")
ETHERNET = 1


def packets(path):
    """Yields the records (header and data) of a little-endian classic pcap file."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < GLOBAL_HEADER.size or struct.unpack_from("<I", data)[0] != MAGIC:
        sys.exit(f"{path}: not a little-endian classic pcap file")
    offset = GLOBAL_HEADER.size
    while offset + RECORD_HEADER.size <= len(data):
        included = RECORD_HEADER.unpack_from(data, offset)[2]
        end = offset + RECORD_HEADER.size + included
        yield data[offset:end]
        offset = end


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--packet-delay", type=float, default=0.045)
    parser.add_argument("--file-delay", type=float, default=0.9)
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()

    out = sys.stdout.buffer
    try:
        # Huginn Net reads the link layer from each packet, so one header fits every file.
        out.write(GLOBAL_HEADER.pack(MAGIC, 2, 4, 0, 0, 65535, ETHERNET))
        out.flush()
        for path in args.files:
            for record in packets(path):
                out.write(record)
                out.flush()
                time.sleep(args.packet_delay)
            time.sleep(args.file_delay)
    except BrokenPipeError:
        # The reader has stopped: nothing left to do.
        pass


if __name__ == "__main__":
    main()
