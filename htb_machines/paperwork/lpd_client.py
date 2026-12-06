#!/usr/bin/env python3
"""Minimal LPD (RFC 1179) client for the Archive_Printer service on port 1515.

Flow (matches server.py):
  1. \x02<queue>\n                    -> receive-job; server is silent on accept, \x01 on reject
  2. <sub><size> <name>\n              -> subcommand header; server answers \x00
  3. <control file>\x00                -> server answers \x00 \x00, then runs Popen on the J line
"""
import argparse
import socket
import time


def recv_some(s, timeout):
    s.settimeout(timeout)
    try:
        return s.recv(1024)
    except socket.timeout:
        return None


def show(step, data):
    if data is None:
        print(f"[{step}] <no reply>")
    elif data == b"":
        print(f"[{step}] <connection closed>")
    else:
        print(f"[{step}] {data!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("-p", "--port", type=int, default=1515)
    ap.add_argument("-q", "--queue", default="",
                    help="queue name; server checks `queue in VALID_QUEUE` (substring)")
    ap.add_argument("-j", "--job", default="test",
                    help="value placed on the control file's J line (becomes job_name)")
    ap.add_argument("-s", "--sub", type=lambda x: int(x, 0), default=0x02,
                    help="subcommand byte (RFC 1179: 0x02 control file, 0x03 data file)")
    ap.add_argument("-t", "--timeout", type=float, default=3.0)
    a = ap.parse_args()

    control = f"Hkali\nPkali\nJ{a.job}\nldfA001kali\n".encode()

    t0 = time.time()
    with socket.create_connection((a.host, a.port), timeout=a.timeout) as s:
        # 1. receive-job + queue in one packet (server does a single recv)
        s.sendall(b"\x02" + a.queue.encode() + b"\n")
        r = recv_some(s, 1.0)
        show("queue", r)
        if r == b"\x01":
            print("queue rejected")
            return

        # 2. subcommand header
        s.sendall(bytes([a.sub]) + f"{len(control)} cfA001kali\n".encode())
        show("header", recv_some(s, a.timeout))

        # 3. control file + trailing NUL
        s.sendall(control + b"\x00")
        show("content", recv_some(s, a.timeout))
        show("content+", recv_some(s, 1.0))

    print(f"sent J line: {a.job!r}")
    print(f"elapsed: {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
