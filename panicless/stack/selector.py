"""Tiny stdlib client for the relay's owner-only Unix socket."""

import re
import socket
import sys

COMMAND = "/tmp/select.sock"
VERSION = r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}"


def parse(args):
    match args:
        case ["current" | "timing" as action]:
            return action, None, None, None
        case ["probe" | "attach" as action, "a" | "b" as lane, crs] if re.fullmatch(VERSION, crs):
            return action, None, lane, crs
        case ["move" | "policy" | "rescue" as action, old, new, crs] if (old, new) in (
            ("a", "b"),
            ("b", "a"),
        ) and re.fullmatch(VERSION, crs):
            return action, old, new, crs
        case _:
            raise ValueError("Invalid selector command")


def request(args):
    parse(args)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(20)
        client.connect(COMMAND)
        client.sendall((" ".join(args) + "\n").encode("ascii"))
        with client.makefile("rb") as stream:
            # One response per connection. Reject extra lines and oversized replies.
            answer = stream.read(64)
    match args[0]:
        case "timing":
            valid = re.fullmatch(rb"[0-9]{1,18} [0-9]{1,18} [0-9]{1,18}\n", answer)
        case "move" | "policy":
            valid = answer in (b"ok\n", b"busy\n")
        case "current":
            valid = answer in (b"a\n", b"b\n", b"empty\n")
        case _:
            valid = answer == b"ok\n"
    if not valid:
        raise ValueError("Unconfirmed selection")
    return answer.strip().decode("ascii")


if __name__ == "__main__":
    try:
        print(request(sys.argv[1:]))
    except (OSError, ValueError):
        raise SystemExit(2) from None
