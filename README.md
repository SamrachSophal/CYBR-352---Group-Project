# ping_monitor.sh
### "Report the system if it's being pinged" — an ICMP/ping monitoring automation tool

A CYBR 352 (Bash Scripting) final project. This repository contains a
single, self-contained Bash script and its full documentation.

---

## 1. Project Overview

### Topic
System monitoring and shell-scripting automation: **detecting and reporting
incoming ping (ICMP echo) traffic**. This addresses a real-world Linux
administration and security concern — unsolicited ICMP echo requests are
frequently the first sign of network reconnaissance or a ping sweep. Instead
of a human watching the network manually, this script automates detection and
logs every event.

### What the script does
`ping_monitor.sh` runs a short, real packet-capture window with `tcpdump` and:

1. **Detects inbound ICMP echo requests** — determines whether this host is
   being pinged using `tcpdump -Q in` with BPF filter `icmp[icmptype] == 8`
   (automatically falling back to `icmp[icmptype] == 8 and dst host <local_ip>`
   if the interface driver does not support `-Q in`).
2. **Identifies the pinger(s)** — extracts and de-duplicates the IPv4 source
   addresses of hosts that pinged this machine, and performs best-effort
   reverse-DNS lookup via `getent`.
3. **Confirms the host replied** — reads the kernel `OutEchoReps` counter from
   `/proc/net/snmp` before and after the capture window and reports the delta
   (echo replies sent by this host).
4. **Reports** — writes a timestamped report to `stdout` and appends it to
   `logs/ping_report_YYYY-MM-DD.log`, with optional email delivery via `mailx`.
5. **Automates** — installs an idempotent root `cron` job (`--setup-cron`) so
   the host is monitored continuously without manual intervention.

The project uses **real security and administration tools** (`tcpdump`, Linux
procfs kernel counters, `ip`, `getent`, `cron`) and produces **real,
non-simulated output**.

### Objectives / learning goals met
- **Automation:** a single root `cron`-driven command replaces manual monitoring.
- **Error handling:** `set -euo pipefail`, dependency checks, CLI input
  validation, rubric exit codes (`0`/`1`/`2`), temp-file cleanup trap, and
  meaningful error messages written to **stderr**.
- **Structured code:** modular functions, loops, `if/else` and `case`
  statements, ShellCheck-clean syntax, and no hardcoded paths (all paths
  managed via configuration variables or resolved dynamically).

### Team members
| Name | ID |
|------|-----|
| Sophal Samrach | 2024037 |
| Pov Visal | 2024063 |

### Ethical use
This tool captures network traffic. Use it **only** on hosts and networks you
own or have explicit written permission to test. Packet-capture tools must
never be run against systems you are not authorized to inspect.

---

## 2. Dependencies

The script targets **Debian / Ubuntu / Kali Linux** and must be run with
**root** privileges for packet capture (`CAP_NET_RAW` required by `tcpdump`)
and root crontab management (`--setup-cron`).

| Tool | Purpose | Install command |
|------|---------|-----------------|
| `bash` | Script interpreter (4+ for `mapfile`) | Preinstalled on Debian / Ubuntu / Kali |
| `tcpdump` | Real packet capture of inbound ICMP echo traffic | `sudo apt install tcpdump` |
| `ip` | Network interface auto-detection and IPv4 address lookup | `sudo apt install iproute2` |
| `grep` / `sed` / `awk` | Parse capture output, `/proc/net/snmp`, and crontab | `sudo apt install grep sed gawk` |
| `timeout`, `date`, `mktemp`, `sort`, `tee`, `wc` | Capture windowing, timestamps, temp files, deduplication, and logging | Part of `coreutils` (preinstalled) |
| `hostname` | Hostname used in emailed report subjects | Part of `hostname` / `inetutils` (preinstalled) |
| `crontab` *(required for `--setup-cron`)* | Reads and installs root crontab entries | `sudo apt install cron` |
| `systemctl` *(optional, used by `--setup-cron`)* | Checks whether the `cron` daemon is active | Part of `systemd` (normally preinstalled) |
| `realpath` *(optional, used by `--setup-cron`)* | Resolves absolute paths (falls back to `pwd -P`) | Part of `coreutils` (preinstalled) |
| `getent` *(optional)* | Reverse-DNS lookup of pinger IP addresses | Part of `libc-bin` (normally preinstalled) |
| `mailx` *(optional)* | Emails today's report when `-e` is supplied | `sudo apt install mailutils` |

`check_deps` validates all 12 core runtime commands (`tcpdump`, `timeout`,
`grep`, `sed`, `awk`, `date`, `ip`, `hostname`, `mktemp`, `sort`, `tee`, `wc`)
before capturing and warns if optional `getent` is unavailable. `setup_cron`
additionally checks for `crontab` (and `systemctl` if present).

### Install the main tools
```bash
sudo apt update
sudo apt install -y tcpdump iproute2 gawk sed grep coreutils
```

Optional packages for cron scheduling and email alerts:
```bash
sudo apt install -y cron mailutils
```

### Enable supporting services (recommended)
```bash
sudo systemctl enable --now rsyslog cron ssh
```

---

## 3. Usage

### Getting started
Make the script executable and inspect the built-in help:

```bash
chmod +x ping_monitor.sh
./ping_monitor.sh --help
```

Packet captures and `--setup-cron` must be run as **root** (`sudo`); the script
checks the effective UID and exits with code `1` otherwise. (`--help` and
`--report-only` do not require root.) When `-i` is omitted, the active
interface is auto-detected from the default route (`ip route show default`),
falling back to common names (`eth0`, `ens33`, `enp0s3`, `enp0s8`, `eth1`) and
then the first non-loopback `UP` interface (`ip -o link show up`). Pass
`-i any` to listen on all interfaces.

### Options (`--help` output)
```text
ping_monitor.sh v1.0.0 — "report the system if it's being pinged"

USAGE:
  sudo ping_monitor.sh [options]

OPTIONS:
  -d <secs>       Capture window in seconds (default: 5)
  -i <iface>      Network interface to sniff, or 'any' (default: auto-detect)
  -o <dir>        Directory for dated reports (default: logs)
  -e <email>      Also email the report to this address (requires mailx)
  --report-only   Show the latest report on record and exit
  --setup-cron    Add a root cron entry to run this script every 5 min
  -h, --help      Show this help and exit

EXAMPLES:
  sudo ping_monitor.sh -d 10                     # 10s capture, auto interface
  sudo ping_monitor.sh -i eth0 -e admin@x.com    # sniff eth0 and email report
  sudo ping_monitor.sh --setup-cron              # install the root cron job

NOTES:
  * Must run as root (tcpdump needs CAP_NET_RAW; --setup-cron edits root's crontab).
  * Test it by pinging this host from another machine while a run is active.
```

### Argument validation
All command-line options are validated in `parse_args` before any privileged
work runs (invalid inputs print an error to `stderr` and exit with code `2`):

- `-d <secs>`: must be a positive integer (`^[1-9][0-9]*$`).
- `-i <iface>`: must match `^[A-Za-z0-9][A-Za-z0-9_.:-]*$` (allows `any` as
  well as VLAN/alias/hyphenated interface names); non-`any` interfaces are
  verified with `ip link show`.
- `-o <dir>`: must be non-empty and must not start with `-`.
- `-e <email>`: must match a valid email format
  (`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`).

### Example commands

Run a 10-second capture with automatic interface detection:
```bash
sudo ./ping_monitor.sh -d 10
```

Force a specific interface and email the resulting report:
```bash
sudo ./ping_monitor.sh -i eth0 -e admin@example.com
```

Install a root cron job so the host is monitored automatically every 5 minutes:
```bash
sudo ./ping_monitor.sh --setup-cron
```

Show the latest report already recorded today:
```bash
./ping_monitor.sh --report-only
```

### Cron automation in detail

`sudo ./ping_monitor.sh --setup-cron` verifies root privileges and `crontab`,
checks whether the `cron` service is active via `systemctl` (when available),
creates the log directory if needed, resolves both the script path and log
directory to absolute paths, and installs a self-documented entry directly
into **root's crontab** (no `sudo` wrapper required):

```cron
# Ping monitor — auto-added by /path/to/ping_monitor.sh
*/5 * * * * "/path/to/ping_monitor.sh" -d 5 -o "/path/to/logs" >> "/path/to/logs/cron.log" 2>&1
```

If `-i <iface>` and/or `-e <email>` are supplied with `--setup-cron`, they are
forwarded in the generated cron command (for example, `-i "eth0"` and/or
`-e "admin@example.com"` before `>>`). Existing root crontab entries are
preserved (including when root's crontab is initially empty), and re-running
`--setup-cron` for the same script path skips adding a duplicate entry.

### How to test the concept end-to-end

1. On the Linux/Kali host, start a capture:
   ```bash
   sudo ./ping_monitor.sh -d 15
   ```
2. **While it is running**, send a ping from a second device or VM on the same
   network:
   ```bash
   ping <kali-host-ip>       # run on the OTHER machine
   ```
3. When the capture finishes, the report lists the pinger's source IP:
   ```bash
   cat logs/ping_report_$(date +%F).log
   ```

### Exit codes

| Code | Meaning | Example |
|------|---------|---------|
| `0` | Success (report written, help printed, cron configured, or latest report shown) | `sudo ./ping_monitor.sh -d 5` |
| `1` | General error (not root, missing tool, interface/capture error, or no report yet) | `./ping_monitor.sh` without `sudo` |
| `2` | Misuse (invalid or unknown CLI argument) | `sudo ./ping_monitor.sh -d abc` |

---

## 4. Example Output

The examples below match the script's terminal output, dated report format, and
error messages verbatim.

### Normal case — the host is being pinged

```text
$ sudo ./ping_monitor.sh -d 10
Using auto-detected interface: eth0
Capturing ICMP on eth0 for 10s ...
=== Ping Monitor Report ===
Time        : 2026-11-30 14:55:20 +07
Interface   : eth0
Capture win : 10s  (tcpdump, real capture)
ICMP pkts   : 3
OutEchoReps : 1002 -> 1005  (delta 3)
Pinger IPs  : 2
--- Sources that pinged us ---
   10.0.0.7        (no rDNS name)
   192.168.1.50    workstation-a.lab
==================================
Run finished. Reports in: logs/
```

The identical report block is appended to `logs/ping_report_2026-11-30.log`,
which accumulates every run during the day.

### No-ping case (quiet capture window)

```text
$ sudo ./ping_monitor.sh -d 5
Using auto-detected interface: eth0
Capturing ICMP on eth0 for 5s ...
=== Ping Monitor Report ===
Time        : 2026-11-30 15:00:10 +07
Interface   : eth0
Capture win : 5s  (tcpdump, real capture)
ICMP pkts   : 0
OutEchoReps : 1005 -> 1005  (delta 0)
Pinger IPs  : 0
   (no inbound ICMP echo traffic detected)
==================================
Run finished. Reports in: logs/
```

### Error case 1 — not run as root

```text
$ ./ping_monitor.sh
ERROR: must run as root (sudo) — required for packet capture and root cron setup.
```
(exit code `1`, written to `stderr`)

### Error case 2 — invalid capture duration

```text
$ sudo ./ping_monitor.sh -d abc
ERROR: '-d' must be a positive integer number of seconds, got 'abc'
```
(exit code `2`, written to `stderr`)

### Error case 3 — invalid email address

```text
$ sudo ./ping_monitor.sh -e not-an-email
ERROR: invalid email address 'not-an-email'
```
(exit code `2`, written to `stderr`)

### Error case 4 — missing dependency

```text
$ sudo ./ping_monitor.sh
ERROR: required command not found: 'tcpdump'
ERROR: install missing tools, e.g.:  sudo apt install tcpdump iproute2 gawk sed grep coreutils
```
(exit code `1`, written to `stderr` before any capture starts)

---

## 5. Functions

| Function | What it does | Inputs | Outputs |
|----------|--------------|--------|---------|
| `log_err` | Prints an `ERROR:` message to **stderr** | message text | writes to `stderr` |
| `die` | Logs an error via `log_err` and exits with a rubric exit code | exit code, message | exits script (`1` or `2`) |
| `cleanup` | `EXIT` trap handler that removes temporary capture files (`RAW_CAPTURE`, `ERR_CAPTURE`) | none (reads temp file globals) | deletes temporary files |
| `check_root` | Refuses to run unless effective UID is `0` (needed for `tcpdump` and root crontab) | none | exits `1` if not root |
| `check_deps` | Verifies all 12 required tools exist in `PATH` and warns if optional `getent` is absent | none | exits `1` if a required tool is missing |
| `detect_interface` | Auto-detects active interface via default route, common Linux/VM names, or first non-loopback `UP` link | none | echoes interface name (e.g. `eth0`) |
| `get_interface_ip` | Returns the primary IPv4 address for an interface (used by `capture_pings` fallback; empty for `any`) | interface name | echoes IPv4 address or empty |
| `get_icmp_echoreps` | Reads `OutEchoReps` from `/proc/net/snmp` (`$SNMP_FILE`, matching `/^Icmp:/`) | none | echoes an integer (`0` fallback) |
| `capture_pings` | Runs `timeout --signal=INT` + `tcpdump -Q in -n -l -tt "icmp[icmptype] == 8"` (inbound echo requests only), falling back to `dst host <local_ip>` if `-Q in` fails; checks exit status and reports stderr on error | seconds, output file, optional stderr file | echoes packet count (or exits `1` on failure) |
| `extract_sources` | Extracts and de-duplicates IPv4 source addresses of ICMP echo requests from raw capture output | raw capture file | echoes unique source IPs |
| `resolve_name` | Best-effort reverse-DNS lookup via `getent hosts` (safe under `set -euo pipefail`) | IPv4 address | echoes hostname (or empty) |
| `write_report` | Formats a timestamped report, prints it to `stdout`, and appends it to today's log via `tee -a` | report path, baseline, after, packet count, source IPs | writes report to `stdout` and log file |
| `send_email` | Emails today's report via `mailx` when `-e` is supplied (warns and skips if `mailx` is absent) | report path | sends email and prints status |
| `show_last_report` | Displays the last 40 lines of today's log file for `--report-only` | none | prints report or returns `1` |
| `resolve_abs_path` | Resolves a file or directory to an absolute path using `realpath` with a `pwd -P` fallback | path | echoes absolute path |
| `setup_cron` | Checks root, `crontab`, and `cron` service (`systemctl`), resolves absolute paths, and idempotently installs the root crontab entry | none | updates and prints root's crontab |
| `print_usage` | Prints version, usage, options, examples, and notes | none | writes usage to `stdout` |
| `parse_args` | Parses and validates all CLI options (`-d`, `-i`, `-o`, `-e`, `--report-only`, `--setup-cron`, `-h`/`--help`) | `argv` | sets global option variables or exits `2` |
| `main` | Orchestrates argument parsing, mode dispatch, capture lifecycle, reporting, and optional email delivery | `argv` | exits `0`, `1`, or `2` |

### How the data flows
```text
parse_args -> (--setup-cron -> setup_cron) | (--report-only -> show_last_report)
           -> check_root -> check_deps -> detect_interface
           -> get_icmp_echoreps (baseline) -> trap cleanup EXIT
           -> capture_pings (tcpdump -Q in; fallback via get_interface_ip)
           -> get_icmp_echoreps (after) -> extract_sources
           -> write_report (uses resolve_name) -> optional send_email
```

---

## 6. References

- **GNU Bash Reference Manual** — Free Software Foundation (shell syntax,
  arrays, `mapfile`, parameter expansion, and `set -euo pipefail`):
  https://www.gnu.org/software/bash/manual/
- **`tcpdump(1)` and `pcap-filter(7)`** — The Tcpdump Group (packet capture,
  `-Q in` inbound direction flag, line buffering `-l`, and BPF `icmp[icmptype]`
  filter expressions):
  https://www.tcpdump.org/manpages/
- **`crontab(5)`** — Linux Programmer's Manual (crontab time fields and
  scheduling format):
  https://man7.org/linux/man-pages/man5/crontab.5.html
- **`proc(5)` (`/proc/net/snmp`)** — Linux Programmer's Manual (procfs kernel
  ICMP/IP/TCP/UDP MIB counters, including `Icmp` `OutEchoReps`):
  https://man7.org/linux/man-pages/man5/proc.5.html
- **`ip(8)`** — Linux Programmer's Manual (`iproute2` interface, address, and
  routing inspection):
  https://man7.org/linux/man-pages/man8/ip.8.html
- **RFC 792: Internet Control Message Protocol (ICMP)** — J. Postel, IETF
  (ICMP Echo Request Type 8 and Echo Reply Type 0 specification):
  https://datatracker.ietf.org/doc/html/rfc792
- **Nmap Network Scanning: Host Discovery** — Gordon Lyon (ICMP echo ping
  sweeps and network reconnaissance fundamentals):
  https://nmap.org/book/man-host-discovery.html
- **OWASP Foundation** — Open Worldwide Application Security Project (network
  and application security testing guidance):
  https://owasp.org/
- **ShellCheck** — KoalaMan (static analysis tool for Bash/sh scripts):
  https://github.com/koalaman/shellcheck
