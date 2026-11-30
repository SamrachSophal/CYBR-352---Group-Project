# ping_monitor.sh
### "Report the system if it's being pinged" — an ICMP/ping monitoring automation tool

A CYBR 352 (Bash Scripting) final project. This repository contains a
single, self-contained Bash script and its full documentation.

---

## 1. Project Overview

### Topic
System monitoring and shell-scripting automation: **detecting and reporting
incoming ping (ICMP echo) traffic**. This addresses a real-world Linux
administration/security concern — unsolicited ICMP traffic is frequently the
first sign of network reconnaissance or a ping sweep. Instead of a human
watching the network, this script does the watching automatically and logs what
it finds.

### What the script does
`ping_monitor.sh` runs a short, real packet-capture window with `tcpdump` and:

1. **Detects inbound ICMP echo requests** — i.e. whether this host is being
   pinged — using a BPF filter restricted to inbound echo requests.
2. **Identifies the pinger(s)** — extracts and de-duplicates the source IP
   addresses of everyone who pinged the host, and attempts reverse-DNS lookup.
3. **Confirms the host replied** — reads the kernel `OutEchoReps` counter from
   `/proc/net/snmp` before and after the capture and reports the delta (echo
   replies the host sent).
4. **Reports** — writes a dated report to `logs/ping_report_YYYY-MM-DD.log`
   and can optionally email it with `mailx`.
5. **Automates** — can be installed as a `cron` job so the host is monitored
   continuously with no manual intervention.

The project uses **real security/administration tools** (`tcpdump`, kernel
counters, `getent`) and produces **real, non-simulated output**.

### Objectives / learning goals met
- **Automation:** a single `cron`-driven command replaces manual monitoring.
- **Error handling:** `set -euo pipefail`, dependency checks, input validation,
  exit codes `0/1/2`, and meaningful messages written to **stderr**.
- **Structured code:** modular functions, loops, `if/else` and `case`
  statements, no hardcoded paths (all in configuration variables).

### Team members
| Name | ID |
|------|-----|
| *Member 1* | *Student ID* |
| *Member 2* | *Student ID* |
| *Member 3* | *Student ID* |

> **Note:** replace the table above with your team's real names and IDs before
> submission (team size 1–3; delete unused rows).

### Ethical use
This tool captures network traffic. Use it **only** on hosts and networks you
own or have explicit written permission to test. Capture tools must never be
run against systems you are not authorized to inspect.

---

## 2. Dependencies

The script targets **Debian / Ubuntu / Kali Linux** and must be run with
**root** privileges (required by `tcpdump`).

| Tool | Purpose | Install command |
|------|---------|-----------------|
| `bash` | Script interpreter | preinstalled on all Linux distributions |
| `tcpdump` | Real packet capture of ICMP traffic | `sudo apt install tcpdump` |
| `ip` | Network interface auto-detection | `sudo apt install iproute2` |
| `grep` / `sed` / `awk` | Parse capture output and `/proc/net/snmp` | `sudo apt install grep sed gawk` |
| `timeout` | Stop `tcpdump` after the capture window | part of `coreutils` (preinstalled) |
| `getent` *(optional)* | Reverse-DNS lookup of pinger IPs | part of `libc-bin` (normally present) |
| `mailx` *(optional)* | Email the report when `-e` is used | `sudo apt install mailutils` |

### Install the main tools
```bash
sudo apt update
sudo apt install -y tcpdump iproute2 gawk sed grep coreutils
```

### Enable supporting services (recommended)
```bash
sudo systemctl enable --now rsyslog cron ssh
```
---

## 3. Usage

### Getting started
Make the script executable and confirm it works:

```bash
chmod +x ping_monitor.sh
sudo ./ping_monitor.sh --help
```

All runs must be made as **root** (the script checks UID and exits with an
error otherwise). When no interface is given with `-i`, the active interface is
detected automatically from the default route (falling back through common
names such as `eth0`, `ens33`, `enp0s3`).

### Options
```
USAGE:
  sudo ping_monitor.sh [options]

OPTIONS:
  -d <secs>   Capture window in seconds (default: 5)
  -i <iface>  Network interface to sniff (default: auto-detect)
  -o <dir>    Directory for dated reports (default: logs)
  -e <email>  Also email the report to this address (requires mailx)
  --report-only   Show the latest report on record and exit
  --setup-cron    Add a cron entry to run this script every 5 min
  -h, --help      Show this help and exit
```

### Example commands

Run a 10-second capture with automatic interface detection:
```bash
sudo ./ping_monitor.sh -d 10
```

Force a specific interface and email the resulting report:
```bash
sudo ./ping_monitor.sh -i eth0 -e admin@example.com
```

Install a cron job so the host is monitored automatically every 5 minutes:
```bash
sudo ./ping_monitor.sh --setup-cron
```

Show the latest report already recorded today:
```bash
./ping_monitor.sh --report-only
```

### Cron automation in detail

`--setup-cron` verifies the `cron` service is running and adds a
self-documented `crontab` entry that invokes the script every 5 minutes, so
monitoring continues with no manual intervention:

```cron
*/5 * * * * /usr/bin/sudo /path/to/ping_monitor.sh -d 5 -o "logs" >> logs/cron.log 2>&1
```

The entry directs the script's output to `logs/cron.log`. Existing crontab
entries are preserved; if the entry already exists, `--setup-cron` detects it
and does not add a duplicate.

### How to test the concept end-to-end

1. On the Kali host, start a capture:
   ```bash
   sudo ./ping_monitor.sh -d 15
   ```
2. **While it is running**, send a ping from a second device/VM on the same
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
| `0` | Success (report written) | `sudo ./ping_monitor.sh -d 5` |
| `1` | General error / missing tool / not root | running without `sudo` |
| `2` | Misuse (bad argument) | `sudo ./ping_monitor.sh -d abc` |
---

## 4. Example Output

The examples below show the script's real terminal output and the report it
produces. (Terminal transcript — run `sudo ./ping_monitor.sh -d 10` on a Kali
host while a second machine pings it.)

### Normal case — the host is being pinged

```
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
   192.168.1.50      workstation-a.lab
   10.0.0.7          (no rDNS name)
==================================
Run finished. Reports in: logs/
```

The identical report is appended to `logs/ping_report_2026-11-30.log`, which
accumulates every run during the day.

### No-ping case (quiet capture window)

```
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

```
$ ./ping_monitor.sh
ERROR: must run as root (sudo) so tcpdump can capture packets.
```
(exit code 1)

### Error case 2 — invalid capture duration

```
$ sudo ./ping_monitor.sh -d abc
ERROR: '-d' must be a positive integer number of seconds, got 'abc'
```
(exit code 2)

### Error case 3 — missing dependency

```
$ sudo ./ping_monitor.sh
ERROR: required command not found: 'tcpdump'
ERROR: install missing tools, e.g.:  sudo apt install tcpdump net-tools dnsutils
```
(exit code 1 — emitted before anything is captured)
---

## 5. Functions

| Function | What it does | Inputs | Outputs |
|----------|--------------|--------|---------|
| `log_err` | Prints an error message to **stderr** | message text | writes to stderr |
| `die` | Logs an error and exits with a given code | exit code, message | exits the script |
| `check_root` | Refuses to run unless the user is root (needed by `tcpdump`) | none | exit `1` if not root |
| `check_deps` | Verifies every required command exists before running | none | exit `1` if a tool is missing |
| `detect_interface` | Selects the active interface (default route, then common names) | none | echoes an interface name (e.g. `eth0`) |
| `get_icmp_echoreps` | Reads the `OutEchoReps` counter from `/proc/net/snmp` | none | echoes an integer counter |
| `capture_pings` | Runs `tcpdump` for the window, filtering to inbound ICMP echo requests | seconds, output file | echoes the number of packets |
| `extract_sources` | Extracts and de-duplicates IPv4 addresses that pinged us | raw capture file | echoes unique source IPs |
| `resolve_name` | Best-effort reverse-DNS lookup of a pinger IP | IP address | echoes a hostname (or nothing) |
| `write_report` | Builds a dated report and appends it to today's log | source IPs, counters, packet count | writes report and to stdout |
| `send_email` | Emails today's report when `-e` is given | report path | sends email (optional) |
| `show_last_report` | Prints the latest report on record (`--report-only`) | none | prints the report (or an error) |
| `setup_cron` | Checks cron and adds a monitor `crontab` entry | none | prints the crontab |
| `print_usage` | Prints the help/usage text | none | writes usage to stdout |
| `parse_args` | Parses all command-line options (`getopts`-style loop) | argv | sets global option variables |
| `main` | Orchestrates the whole run from start to exit | argv | exit code `0` / `1` / `2` |

### How the data flows
```
parse_args  -> check_root/deps  -> detect_interface
          -> get_icmp_echoreps (baseline)
              -> capture_pings (tcpdump window)
          -> get_icmp_echoreps (after)  -> extract_sources
          -> write_report (+ optional send_email)
```

---

## 6. References

- Bash Manual — `man bash` and GNU Bash reference (conditionals, arrays,
  `set -euo pipefail`)
- `tcpdump(8)` — `man tcpdump`; BPF filter syntax (direction `inbound`,
  `icmp[icmptype]`)
- `cron(8)` / `crontab(5)` — `man 5 crontab` for time fields and scheduling
- `/proc/net/snmp` — Linux kernel ICMP/TCP/UDP counters (procfs)
- `ip(8)` / `ss(8)` — interface and routing inspection
- HTTP Modern Network Security / reconnaissance references:
  - Nmap documentation — host discovery & ping sweeps: https://nmap.org/book
  - OWASP — network and perimeter security testing: https://owasp.org
- ICMP protocol — RFC 792, Internet Control Message Protocol:
  https://datatracker.ietf.org/doc/html/rfc792
- `shellcheck` static analysis for Bash: https://github.com/koalaman/shellcheck

---

## Submission

- Package the whole folder as:
  `CYBR352_Project_YourGroupName.zip`
- Confirm the folder contains `ping_monitor.sh`, this `README.md`, and any
  supporting files (e.g. `references.txt`, `assets/`).
- Verify before submitting:
  ```bash
  bash -n ping_monitor.sh      # no output = syntax OK
  shellcheck ping_monitor.sh   # static analysis clean
  sudo ./ping_monitor.sh -d 5  # end-to-end run
  ```