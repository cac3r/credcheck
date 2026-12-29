#!/usr/bin/env python3
"""CredCheck - run NetExec (nxc) against multiple services with one credential.

Given a username + password/NT hash + target, run nxc for each selected
service and print a per-service section: header, command used, raw output.
"""

import argparse
import re
import shutil
import subprocess
import sys

# ANSI colors
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"  # orange/yellow for the Pwn3d! marker
RESET = "\033[0m"


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def colorize(text, enabled):
    """Highlight nxc status tokens: [+] green, [-] red, (Pwn3d!) yellow."""
    if not enabled:
        return text
    # nxc colors its own lines; strip those codes first so ours apply cleanly.
    text = ANSI_RE.sub("", text)
    text = text.replace("(Pwn3d!)", f"{YELLOW}(Pwn3d!){RESET}")
    text = re.sub(r"\[\+\]", f"{GREEN}[+]{RESET}", text)
    text = re.sub(r"\[-\]", f"{RED}[-]{RESET}", text)
    return text


# All protocols supported here (must be valid nxc protocols).
ALL_SERVICES = ["mssql", "vnc", "ftp", "rdp", "wmi", "winrm", "ldap", "smb", "nfs", "ssh"]
DEFAULT_SERVICES = ["smb", "ldap", "mssql", "rdp", "winrm"]


# Status priority so a host's best result wins if it appears on several lines.
STATUS_RANK = {"-": 0, "+": 1, "P": 2}


def parse_service_output(output):
    """Parse nxc output lines into {host: status} where status is P/+/-.

    Relies on nxc's line format: PROTO HOST PORT HOSTNAME [token] ...
    Only lines with a [+]/[-] token and a numeric port field are considered.
    """
    parsed = {}
    for line in output.splitlines():
        clean = ANSI_RE.sub("", line)
        if "[+]" in clean:
            status = "P" if "(Pwn3d!)" in clean else "+"
        elif "[-]" in clean:
            status = "-"
        else:
            continue
        parts = clean.split()
        if len(parts) < 4 or not parts[2].isdigit():
            continue  # not a host result line (e.g. script/info line)
        host = parts[1]
        if STATUS_RANK[status] >= STATUS_RANK.get(parsed.get(host, "-"), 0):
            parsed[host] = status
    return parsed


def print_summary(results, host_order, services, use_color, hits_only):
    """Render a host x service matrix of access results."""
    cell_color = {"+": GREEN, "P": YELLOW, "-": RED}

    def paint(text, status):
        if not use_color:
            return text
        return f"{cell_color[status]}{text}{RESET}"

    hosts = host_order
    if hits_only:
        hosts = [h for h in host_order if any(
            results.get(h, {}).get(s) in ("+", "P") for s in services)]

    print("=" * 60)
    print(" SUMMARY".center(60))
    print("=" * 60)

    if not hosts:
        print("(no host results parsed)" if not host_order else "(no hosts with access)")
        print("    (+ = access, P = Pwn3d!, - = no/fail)")
        return

    headers = [s.upper() for s in services]
    host_w = max([len("HOST")] + [len(h) for h in hosts])
    col_w = [max(len(h), 1) for h in headers]

    header_row = "HOST".ljust(host_w) + "  " + "  ".join(
        h.center(w) for h, w in zip(headers, col_w))
    print(header_row)

    for host in hosts:
        row = host.ljust(host_w) + "  "
        cells = []
        for svc, w in zip(services, col_w):
            status = results.get(host, {}).get(svc)
            if status is None:
                cells.append(" ".center(w))  # service not run / no line for host
            else:
                cells.append(paint(status.center(w), status))
        row += "  ".join(cells)
        print(row)

    print("    (+ = access, P = Pwn3d!, - = no/fail, blank = no result)")


def build_command(nxc, service, target, args):
    cmd = [nxc, service, target, "-u", args.username]
    if args.hash:
        cmd += ["-H", args.hash]
    else:
        cmd += ["-p", args.password]
    if args.domain:
        cmd += ["-d", args.domain]
    if args.local_auth:
        cmd += ["--local-auth"]
    if args.extra:
        cmd += args.extra
    return cmd


def run_service(nxc, service, target, args):
    """Run nxc for one service, print its section, return {host: status}."""
    cmd = build_command(nxc, service, target, args)
    printable = " ".join(cmd)

    print("=" * 60)
    print(f" SERVICE: {service.upper()}")
    print("=" * 60)
    print(f"[*] Command: {printable}")
    print("[*] Output:")

    if args.dry_run:
        print("(dry-run: not executed)\n")
        return {}

    output = ""
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,  # nxc logs to stderr; merge so nothing is lost
            text=True,
            timeout=args.timeout,
        )
        output = proc.stdout.rstrip("\n")
        print(colorize(output, args.use_color) if output else "(no output)")
    except subprocess.TimeoutExpired:
        print(f"[!] Timed out after {args.timeout}s")
    except FileNotFoundError:
        print(f"[!] nxc binary not found: {nxc}")
        sys.exit(2)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] Error running nxc: {exc}")
    print()
    return parse_service_output(output)


def parse_services(value):
    services = [s.strip().lower() for s in value.split(",") if s.strip()]
    invalid = [s for s in services if s not in ALL_SERVICES]
    if invalid:
        raise argparse.ArgumentTypeError(
            f"invalid service(s): {', '.join(invalid)}. "
            f"Choose from: {', '.join(ALL_SERVICES)}"
        )
    return services


def main():
    parser = argparse.ArgumentParser(
        description="Run NetExec (nxc) against multiple services with one credential.",
        epilog="Example: credcheck.py -u jdoe -p 'P@ss' -t 10.0.0.5 -d north.local --all",
    )
    parser.add_argument("-u", "--username", required=True, help="Username")

    auth = parser.add_mutually_exclusive_group(required=True)
    auth.add_argument("-p", "--password", help="Password")
    auth.add_argument("-H", "--hash", help="NT hash (LM:NT or NT)")

    parser.add_argument("-t", "--target", required=True, help="Target IP / host / range / file")
    parser.add_argument("-d", "--domain", help="Domain (optional, recommended for AD)")
    parser.add_argument("--local-auth", action="store_true", help="Pass --local-auth to nxc")

    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-s",
        "--services",
        type=parse_services,
        help=f"Comma-separated services (default: {','.join(DEFAULT_SERVICES)}). "
        f"Options: {','.join(ALL_SERVICES)}",
    )
    group.add_argument(
        "--all",
        action="store_true",
        help=f"Run all services: {','.join(ALL_SERVICES)}",
    )

    parser.add_argument(
        "--nxc", default="nxc", help="Full path to nxc binary (default: nxc from PATH)"
    )
    parser.add_argument(
        "--timeout", type=int, default=None, help="Per-service timeout in seconds (default: none)"
    )
    parser.add_argument(
        "--extra",
        nargs=argparse.REMAINDER,
        help="Everything after --extra is appended verbatim to each nxc command",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print commands without running")
    parser.add_argument(
        "--no-color", action="store_true", help="Disable colored output (auto-off when piped)"
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print a host x service access matrix at the end",
    )
    parser.add_argument(
        "--summary-hits-only",
        action="store_true",
        help="In the summary, show only hosts with at least one access (implies --summary)",
    )

    args = parser.parse_args()

    # Color only when writing to a real terminal, unless explicitly disabled.
    args.use_color = sys.stdout.isatty() and not args.no_color

    if args.all:
        services = ALL_SERVICES
    elif args.services:
        services = args.services
    else:
        services = DEFAULT_SERVICES

    # Resolve binary up front (skip the check on dry-run so you can preview anywhere).
    nxc = args.nxc
    if not args.dry_run and shutil.which(nxc) is None and "/" not in nxc:
        print(f"[!] '{nxc}' not found in PATH. Use --nxc /full/path/to/nxc", file=sys.stderr)
        sys.exit(2)

    results = {}       # host -> {service -> status}
    host_order = []    # hosts in first-seen order

    for service in services:
        parsed = run_service(nxc, service, args.target, args)
        for host, status in parsed.items():
            if host not in results:
                results[host] = {}
                host_order.append(host)
            results[host][service] = status

    if (args.summary or args.summary_hits_only) and not args.dry_run:
        print_summary(results, host_order, services, args.use_color, args.summary_hits_only)


if __name__ == "__main__":
    main()
