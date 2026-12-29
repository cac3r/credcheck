## CredCheck

```
python3 CredCheck.py -u robb.stark -p sexywolfy -t 192.168.56.0/24 -s smb,ldap,mssql,winrm --summary
```

[![Demo](demo/thumb.png)](https://github.com/cac3r/credcheck/raw/refs/heads/main/demo/demo.mp4)

A simple but useful [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) wrapper for quick credential access triage in Active Directory. Pass one credential and a target (system or range), and CredCheck runs `nxc` against each selected service, printing a clean per-service section: service header, command used, raw output.

Handy in an assumed compromise engagement or when you've just recovered a credential (password or NT hash) and want to see, in one shot, which services it can touch instead of typing a separate `nxc <proto> ...` for SMB, LDAP, MSSQL, RDP, WinRM, and so on.

### Requirements

- Python 3
- [NetExec](https://github.com/Pennyw0rth/NetExec) installed and on your `PATH` as `nxc` (or point full path to it with `--nxc`)

### Usage

```
python3 CredCheck.py -u USERNAME (-p PASSWORD | -H HASH) -t TARGET [options]
```

#### Required

|Flag|Description|
|---|---|
|`-u`, `--username`|Username|
|`-p`, `--password`|Password (mutually exclusive with `-H`)|
|`-H`, `--hash`|NT hash, `LM:NT` or `NT` (mutually exclusive with `-p`)|
|`-t`, `--target`|Target IP / hostname / range / file|

#### Options

| Flag                  | Description                                                                    |
| --------------------- | ------------------------------------------------------------------------------ |
| `-d`, `--domain`      | Domain                                                                         |
| `--local-auth`        | Pass `--local-auth` to nxc (local account auth)                                |
| `-s`, `--services`    | Comma-separated services to run (see below)                                    |
| `--all`               | Run every supported service                                                    |
| `--nxc PATH`          | Full path to the `nxc` binary (default: `nxc` from `PATH`)                     |
| `--timeout N`         | Per-service timeout in seconds (default: none)                                 |
| `--extra ...`         | Everything after `--extra` is appended verbatim to each nxc command            |
| `--summary`           | Print a host × service access matrix at the end                                |
| `--summary-hits-only` | In the summary, show only hosts with at least one access (implies `--summary`) |
| `--no-color`          | Disable colored output (auto-disabled when piped)                              |
| `--dry-run`           | Print the commands without running them                                        |

`-s` and `--all` are mutually exclusive.

### Services

**Default:** `smb`, `ldap`, `mssql`, `rdp`, `winrm`

**All supported:** `mssql`, `vnc`, `ftp`, `rdp`, `wmi`, `winrm`, `ldap`, `smb`, `nfs`, `ssh`

Invalid service names are rejected before anything runs.

### Output

For each service, in order:

1. A boxed `SERVICE:` header
2. The exact `nxc` command used
3. nxc's raw output (stdout + stderr merged, so success/`[+]` lines logged to stderr are never lost)

Status tokens are colorized for quick scanning when writing to a terminal:

- `[+]` → green
- `[-]` → red
- `(Pwn3d!)` → yellow/orange

Color is automatically turned off when output is piped or redirected to a file, so reports stay clean. Use `--no-color` to force it off.

#### Summary matrix (`--summary`)

With `--summary`, after all the per-service sections CredCheck prints a host × service matrix so you can see at a glance where a credential lands — especially useful when the target is a range or host list, since nxc returns one result line per host:

```
===================  SUMMARY  ===================
HOST       SMB  LDAP  MSSQL  RDP  WINRM
10.0.0.5    +    +     -      -    +
10.0.0.6    -    -     -      -    -
10.0.0.7    P    +     P      -    P
    (+ = access, P = Pwn3d!, - = no/fail, blank = no result)
```

Use `--summary-hits-only` to drop hosts with no access at all (handy for large sweeps). The matrix is parsed from nxc's output lines; the raw per-service sections above it are always authoritative if nxc ever changes its output format.

## Examples

```bash
# Defaults (smb, ldap, mssql, rdp, winrm) with a password
python3 credcheck.py -u jdoe -p 'P@ssw0rd!' -t 10.0.0.5 -d north.local

# NT hash, every supported service
python3 credcheck.py -u administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 -t 10.0.0.5 --all

# Scan a range and print the access matrix at the end
python3 credcheck.py -u jdoe -p 'P@ssw0rd!' -t 10.0.0.0/24 -d north.local --summary-hits-only

# Specific services only
python3 credcheck.py -u jdoe -p 'P@ssw0rd!' -t 10.0.0.5 -s smb,winrm,mssql

# Custom nxc path + per-service timeout
python3 credcheck.py -u jdoe -p pass -t 10.0.0.5 --nxc /opt/netexec/nxc --timeout 30

# Local account authentication
python3 credcheck.py -u administrator -p 'LocalP@ss' -t 10.0.0.5 --local-auth

# Append extra nxc flags to every command (e.g. enumerate shares / use Kerberos)
python3 credcheck.py -u jdoe -p pass -t 10.0.0.5 --extra --shares

# Preview the commands without executing
python3 credcheck.py -u jdoe -p pass -t 10.0.0.5 --all --dry-run

# Save a clean (uncolored) report to a file
python3 credcheck.py -u jdoe -p pass -t 10.0.0.5 --all > credcheck_10.0.0.5.txt
```

## Notes

- The `[*] Command:` line prints the password/hash in cleartext for reproducibility. Keep that in mind when redirecting output to a report file.
- CredCheck doesn't interpret results, it just runs nxc and formats the raw output per service. Interpretation (what access each `[+]`/`(Pwn3d!)` actually grants) is up to the tester's knowledge.

---

For use only against systems you own or are explicitly authorized to test. Unauthorized access to computer systems is illegal.
