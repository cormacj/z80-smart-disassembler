#!/usr/bin/env python3
"""string_finder.py - find text strings in a binary file and write them out in
a template file for use with z80-disassembler.py

Run with -h for full help.
"""

import argparse
import os
import re
import sys

EPILOG = """\
Strings can end in many ways, so I had to allow for all of the ways I've found (so far).

  1. Zero byte      "String 1",0     the 00 is counted as part of the string.
  2. High-bit byte  FORMA,'T'+128    the last letter has bit 7 set, eg RSX names.
                    Only accepted when the run ends in a letter and the
                    high-bit byte is also a letter (to avoid matching
                    machine code). Disable with --no-highbit.
  3. Delimiter      "A$B$C$"         optional 4th argument. A run is split
                    after every delimiter character, giving "A$", "B$", "C$".
  A string may also simply end at the first non-printable byte.

Example output
  ;db "User No.(0-15) :$"
  0x300,0x311,s,S_300

This is the standard template format for my z80 disassember.
The format is:
 string location in memory,end of string in memory,s (for string data), and the label.

Examples
  %(prog)s binaryfile.bin strings.txt 0x100 "$"
  %(prog)s binaryfile.bin strings.txt 0x100
  %(prog)s binaryfile.bin strings.txt 100h " " -m 6

  For an Amstrad CPC ROM file, which loads at 0xc000 you can use:

  %(prog)s CPM1.rom CPM1-strings-template.txt 0xc000 0x24
"""


def parse_hex(text):
    """Accept 0x100, 0X100, 100h or a bare 100 (all hex)."""
    t = text.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    elif t.lower().endswith("h"):
        t = t[:-1]
    if not t or not re.fullmatch(r"[0-9a-fA-F]+", t):
        raise ValueError
    return int(t, 16)


def parse_delimiter(text):
    """Return the delimiter as a byte value (int).

    One character      -> that literal character   "$"  ->  36
    0x24 or 24h        -> hex number
    anything else      -> decimal number           "36" ->  36
    Raises ValueError if it cannot be understood.
    """
    if len(text) == 1:
        return ord(text)
    t = text.strip()
    if t.lower().startswith("0x") or t.lower().endswith("h"):
        return parse_hex(t)
    if re.fullmatch(r"[0-9]+", t):
        return int(t, 10)
    raise ValueError


def build_parser():
    p = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]),
        description="Find strings in a binary file and list them with "
                    "addresses, relocated by a hex offset.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("input_file", help="binary file to scan (required)")
    p.add_argument("output_file", help="text file to write results to (required)")
    p.add_argument("offset", help="hex start address of the data in memory, "
                   "e.g. 0x100 (file position 0 maps to this address)")
    p.add_argument("delimiter", nargs="?", default=None,
                   help="optional delimiter that terminates strings: a single "
                        'character (e.g. "$") or its code as a hex number '
                        "(0x24 or 24h) or decimal number (36)")
    p.add_argument("-m", "--min-len", type=int, default=4, metavar="N",
                   help="minimum string length (default: 4)")
    p.add_argument("--no-highbit", action="store_true",
                   help="do not look for strings ending in a high-bit letter")
    p.add_argument("--inclusive-end", action="store_true",
                   help="end address = address of last byte (default is one "
                        "past the last byte)")
    p.add_argument("-f", "--force", action="store_true",
                   help="overwrite the output file if it exists")
    return p


def die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    print("Use -h for help.", file=sys.stderr)
    sys.exit(1)


PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\x09\x0a\x0d]+")


def is_letter(b):
    return (65 <= b <= 90) or (97 <= b <= 122)


def find_strings(data, min_len, delimiter, highbit):
    """Yield (start, chunk, terminator, high_char) tuples. terminator is
    None, 'zero' or 'high'; for 'high', high_char is the final letter, which
    is stored in the byte just after the chunk with bit 7 set."""
    n = len(data)
    delim = delimiter          # byte value (int) or None

    for m in PRINTABLE_RUN.finditer(data):
        s, e = m.span()
        run = data[s:e]
        if not run.strip(b" \t\r\n"):
            continue                       # whitespace only

        term = None
        nxt = data[e] if e < n else None
        if nxt == 0:
            term = "zero"
        elif (highbit and nxt is not None and nxt >= 0x80
              and is_letter(nxt & 0x7F) and is_letter(run[-1])):
            term = "high"

        total = len(run) + (1 if term == "high" else 0)
        if total < min_len:
            continue

        # split after each delimiter
        pieces = []
        if delim is not None:
            start = 0
            for i, b in enumerate(run):
                if b == delim:
                    pieces.append((start, i + 1))
                    start = i + 1
            if start < len(run):
                pieces.append((start, len(run)))
        else:
            pieces = [(0, len(run))]

        for idx, (a, b) in enumerate(pieces):
            last = idx == len(pieces) - 1
            if delim is not None and b - a == 1 and run[a] == delim:
                continue                   # lone delimiter, nothing to list
            if last and term is None and b - a < min_len and \
                    (delim is None or run[b - 1] != delim):
                continue                   # short unterminated tail = noise
            if last and term == "high":
                yield s + a, run[a:b], "high", chr(nxt & 0x7F)
            else:
                yield s + a, run[a:b], (term if last else None), None


def format_db(chunk):
    """Build the ';db ...' text for one string."""
    parts = []
    text = []

    def flush():
        if text:
            parts.append('"' + "".join(text) + '"')
            text.clear()

    special = {13: "0Dh", 10: "0Ah", 9: "09h", 34: "22h"}
    for b in chunk:
        if b in special:
            flush()
            parts.append(special[b])
        else:
            text.append(chr(b))
    flush()
    return parts


def main():
    args = build_parser().parse_args()

    # ---- validate arguments -------------------------------------------
    if not os.path.exists(args.input_file):
        die(f"input file '{args.input_file}' does not exist")
    if not os.path.isfile(args.input_file):
        die(f"'{args.input_file}' is not a regular file")
    if not os.access(args.input_file, os.R_OK):
        die(f"input file '{args.input_file}' is not readable")
    if os.path.getsize(args.input_file) == 0:
        die(f"input file '{args.input_file}' is empty")

    try:
        offset = parse_hex(args.offset)
    except ValueError:
        die(f"'{args.offset}' is not a valid hex number (try 0x100)")

    delimiter = None
    if args.delimiter is not None:
        try:
            delimiter = parse_delimiter(args.delimiter)
        except ValueError:
            die(f"'{args.delimiter}' is not a valid delimiter (use one "
                "character, or a number such as 0x24, 24h or 36)")
        if not (delimiter in (9, 10, 13) or 32 <= delimiter <= 126):
            die(f"delimiter value {delimiter} (0x{delimiter:x}) is not a "
                "string character (allowed: 32-126, 9, 10, 13)")

    if args.min_len < 1:
        die("--min-len must be at least 1")

    out_dir = os.path.dirname(os.path.abspath(args.output_file))
    if not os.path.isdir(out_dir):
        die(f"output directory '{out_dir}' does not exist")
    if os.path.isdir(args.output_file):
        die(f"output '{args.output_file}' is a directory")
    if os.path.exists(args.output_file):
        if os.path.samefile(args.input_file, args.output_file):
            die("input and output files are the same file")
        if not args.force:
            die(f"output file '{args.output_file}' exists (use -f to overwrite)")
    if not os.access(out_dir, os.W_OK):
        die(f"cannot write to directory '{out_dir}'")

    # ---- scan -----------------------------------------------------------
    with open(args.input_file, "rb") as f:
        data = f.read()

    lines = []
    count = 0
    for pos, chunk, term, hchar in find_strings(
            data, args.min_len, delimiter, not args.no_highbit):
        length = len(chunk) + (1 if term in ("zero", "high") else 0)
        start = offset + pos
        end = start + length - (1 if args.inclusive_end else 0)

        parts = format_db(chunk)
        if term == "zero":
            parts.append("0")
        elif term == "high":
            parts.append("'%s'+128" % hchar)
        lines.append("\n;db " + ",".join(parts))
        lines.append("0x%x,0x%x,s,S_%X" % (start, end, start))
        count += 1

    with open(args.output_file, "w", newline="\n") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))

    print(f"{count} strings written to {args.output_file}")


if __name__ == "__main__":
    main()
