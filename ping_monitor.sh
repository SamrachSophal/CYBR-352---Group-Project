#!/bin/bash
# =============================================================================
#  ping_monitor.sh — ICMP / Ping Monitoring & Reporting
# -----------------------------------------------------------------------------
#  CYBR 352 — Bash Scripting Final Project
#
#  Concept: A cron-friendly script that detects when the host is being pinged
#  (inbound ICMP echo requests) and writes a dated report of the source IPs
#  that pinged us. Optionally emails the report. Designed to run manually
#  (sudo ./ping_monitor.sh) or from root's crontab.
#
#  Real tools used (not simulated):
#    - tcpdump            actual packet capture on the network interface
#    - /proc/net/snmp     kernel ICMP counters (OutEchoReps delta)
#    - getent             reverse DNS resolution of pinger addresses (optional)
#
#  Mandatory header for all graded scripts:
#    set -euo pipefail   (below) — exit on error, treat unset vars as errors,
#    fail the pipeline if any command in it fails.
# =============================================================================

set -euo pipefail

# --- Configuration (no hardcoded paths — all in variables) -------------------
readonly PROGRAM="${0##*/}"
readonly VERSION="1.0.0"
readonly DEFAULT_DUR=5                             # seconds of capture by default
readonly DEFAULT_LOG_DIR="logs"                    # where dated reports are stored
readonly CRON_MIN=5                                # default cron interval (minutes)
readonly SNMP_FILE="${SNMP_FILE:-/proc/net/snmp}"  # kernel ICMP/net counters
DUR="$DEFAULT_DUR"
LOG_DIR="$DEFAULT_LOG_DIR"
INTERFACE=""                                       # empty => auto-detect
EMAIL=""                                           # empty => no email report
DO_SETUP_CRON=0
REPORT_ONLY=0
RAW_CAPTURE=""                                     # temp file for raw tcpdump output
ERR_CAPTURE=""                                     # temp file for tcpdump stderr

# =============================================================================
#  Utility / error-handling helpers
# =============================================================================

# Print a message to **stderr** so it never corrupts piped output (rubric).
log_err() {
    echo "ERROR: $*" >&2
}

# Exit helper mapping to rubric exit codes:
#   0 success | 1 general error | 2 misuse (bad arguments).
die() {
    local code="$1"; shift
    log_err "$*"
    exit "$code"
}

# Remove temporary capture files on script exit.
cleanup() {
    if [[ -n "${RAW_CAPTURE:-}" ]]; then
        rm -f "$RAW_CAPTURE"
    fi
    if [[ -n "${ERR_CAPTURE:-}" ]]; then
        rm -f "$ERR_CAPTURE"
    fi
}

# =============================================================================
#  FUNCTIONAL SECTION 1 — Dependency & privilege checks
# =============================================================================

# tcpdump requires root (or CAP_NET_RAW), and --setup-cron installs into root's
# crontab. Refuse to run otherwise.
check_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        die 1 "must run as root (sudo) — required for packet capture and root cron setup."
    fi
}

# Verify every external command we rely on is installed before doing any work.
check_deps() {
    local missing=0 cmd
    for cmd in tcpdump timeout grep sed awk date ip hostname mktemp sort tee wc; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_err "required command not found: '$cmd'"
            missing=1
        fi
    done
    if [[ "$missing" -eq 1 ]]; then
        die 1 "install missing tools, e.g.:  sudo apt install tcpdump iproute2 gawk sed grep coreutils"
    fi
    # DNS resolver (getent) is optional for name lookup; warn but keep going.
    if ! command -v getent >/dev/null 2>&1; then
        log_err "'getent' not found — source IPs will be logged without hostnames."
    fi
}

# =============================================================================
#  FUNCTIONAL SECTION 2 — Network interface auto-detection
# =============================================================================

# Pick the active interface: prefer the one used by the default route, then
# fall back through common Kali/VM names, then the first non-loopback UP link.
# User can override with -i (including '-i any').
detect_interface() {
    local iface="" candidate

    iface="$({ ip route show default 2>/dev/null || true; } | \
        awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')"

    if [[ -z "$iface" ]]; then
        for candidate in eth0 ens33 enp0s3 enp0s8 eth1; do
            if ip link show "$candidate" >/dev/null 2>&1; then
                iface="$candidate"
                break
            fi
        done
    fi

    if [[ -z "$iface" ]]; then
        iface="$({ ip -o link show up 2>/dev/null || true; } | \
            awk '{
                name = $2
                sub(/:$/, "", name)
                sub(/@.*/, "", name)
                if (name != "" && name != "lo") {
                    print name
                    exit
                }
            }')"
    fi

    if [[ -z "$iface" ]]; then
        die 1 "could not auto-detect a network interface; use '-i <interface>'"
    fi
    echo "$iface"
}

# Return the primary IPv4 address assigned to an interface (empty if none/any).
get_interface_ip() {
    local iface="$1"
    if [[ "$iface" == "any" ]]; then
        return 0
    fi
    { ip -4 -o addr show dev "$iface" 2>/dev/null || true; } | \
        awk '{ split($4, a, "/"); print a[1]; exit }'
}

# =============================================================================
#  FUNCTIONAL SECTION 3 — ICMP detection
# =============================================================================

# Read the current OutEchoReps counter (= echo replies we have sent, which only
# happens when someone pinged us). Always outputs an integer so arithmetic and
# set -e are never tripped.
get_icmp_echoreps() {
    if [[ ! -r "$SNMP_FILE" ]]; then
        log_err "'$SNMP_FILE' not readable — cannot read ICMP counters."
        echo 0
        return 0
    fi
    awk '
        /^Icmp:/ && !got {
            split($0, a, ":")
            n = split(a[2], h, " ")
            for (j = 1; j <= n; j++) {
                if (h[j] == "OutEchoReps") {
                    idx = j
                    got = 1
                    break
                }
            }
            next
        }
        /^Icmp:/ && got {
            split($0, a, ":")
            split(a[2], v, " ")
            print (idx && v[idx] ~ /^[0-9]+$/ ? v[idx] : 0)
            found = 1
            exit
        }
        END {
            if (!found) {
                print 0
            }
        }
    ' "$SNMP_FILE"
}

# Capture *inbound* ICMP echo requests (type 8) for $1 seconds on $INTERFACE,
# write the raw tcpdump output to $2, and echo the number of packets seen.
# Uses '-Q in' for inbound direction filtering; if the interface/driver does not
# support '-Q in', falls back to filtering by the interface's IPv4 address
# ('icmp[icmptype] == 8 and dst host <local_ip>').
capture_pings() {
    local secs="$1" out="$2" err_file="${3:-$ERR_CAPTURE}"
    local own_err=0 rc=0 local_ip="" err_msg=""

    if [[ -z "$err_file" ]]; then
        err_file="$(mktemp)" || die 1 "cannot create temp stderr capture file"
        own_err=1
    fi

    timeout --signal=INT "$secs" \
        tcpdump -i "$INTERFACE" -Q in -n -l -tt "icmp[icmptype] == 8" \
        >"$out" 2>"$err_file" || rc=$?

    # Exit codes 0, 124 (timeout), and 130 (SIGINT) are normal capture endings.
    if [[ "$rc" -ne 0 && "$rc" -ne 124 && "$rc" -ne 130 ]]; then
        local_ip="$(get_interface_ip "$INTERFACE")"
        if [[ -n "$local_ip" ]]; then
            rc=0
            timeout --signal=INT "$secs" \
                tcpdump -i "$INTERFACE" -n -l -tt \
                "icmp[icmptype] == 8 and dst host $local_ip" \
                >"$out" 2>"$err_file" || rc=$?
        fi
    fi

    if [[ "$rc" -ne 0 && "$rc" -ne 124 && "$rc" -ne 130 ]]; then
        if [[ -s "$err_file" ]]; then
            err_msg="$(awk 'NF { printf "%s%s", (sep ? " | " : ""), $0; sep = 1 }' "$err_file")"
        fi
        if [[ "$own_err" -eq 1 ]]; then
            rm -f "$err_file"
        fi
        if [[ -n "$err_msg" ]]; then
            die 1 "tcpdump failed (exit $rc): $err_msg"
        else
            die 1 "tcpdump failed on interface '$INTERFACE' (exit $rc)"
        fi
    fi

    if [[ "$own_err" -eq 1 ]]; then
        rm -f "$err_file"
    fi

    # Count non-empty lines only (tcpdump prints a trailing blank line on SIGINT).
    awk 'NF { count++ } END { print count + 0 }' "$out"
}

# Pull the unique IPv4 source addresses from a raw tcpdump capture of inbound
# ICMP echo requests (type 8). The source IP is whoever pinged this host.
extract_sources() {
    local raw="$1"
    sed -nE 's/^.*[[:space:]]IP ([0-9]{1,3}(\.[0-9]{1,3}){3}) > .*ICMP echo request.*/\1/p' \
        "$raw" | sort -u
}

# =============================================================================
#  FUNCTIONAL SECTION 4 — Reporting
# =============================================================================

# Resolve a hostname for a pinger IP (best effort; empty string on failure).
resolve_name() {
    local ip="$1"
    if ! command -v getent >/dev/null 2>&1; then
        return 0
    fi
    { getent hosts "$ip" 2>/dev/null || true; } | awk '{ print $2; exit }'
}

# Write a full run report (normal or "no ping" case) into the given log file.
write_report() {
    local report="$1" baseline="$2" after="$3" pings_seen="$4"
    shift 4
    local src_ips=("$@")
    local when src_count report_dir

    when="$(date '+%Y-%m-%d %H:%M:%S %Z')"
    report_dir="$(dirname "$report")"
    mkdir -p "$report_dir" || die 1 "cannot create log directory '$report_dir'"

    # ---------- stdout informational output (reportability) ----------
    {
        echo "=== Ping Monitor Report ==="
        echo "Time        : $when"
        echo "Interface   : $INTERFACE"
        echo "Capture win : ${DUR}s  (tcpdump, real capture)"
        echo "ICMP pkts   : $pings_seen"
        echo "OutEchoReps : $baseline -> $after  (delta $((after - baseline)))"
        src_count="${#src_ips[@]}"
        echo "Pinger IPs  : $src_count"
        if [[ "$src_count" -gt 0 ]]; then
            echo "--- Sources that pinged us ---"
            local ip host
            for ip in "${src_ips[@]}"; do
                host="$(resolve_name "$ip")"
                if [[ -n "$host" ]]; then
                    printf '   %-15s %s\n' "$ip" "$host"
                else
                    printf '   %-15s (no rDNS name)\n' "$ip"
                fi
            done
        else
            echo "   (no inbound ICMP echo traffic detected)"
        fi
        echo "=================================="
    } | tee -a "$report"
}

# Send a copy of today's report to an address via mailx (optional, -e).
send_email() {
    local report="$1"
    if [[ -z "$EMAIL" || ! -r "$report" ]]; then
        return 0
    fi
    if ! command -v mailx >/dev/null 2>&1; then
        log_err "'mailx' not installed — skipping email (sudo apt install mailutils)"
        return 0
    fi
    if mailx -s "Ping Monitor report: $(hostname)" "$EMAIL" < "$report"; then
        echo "Emailed report to $EMAIL"
    else
        log_err "failed to email report"
    fi
}

# Show the most recent entry already on record (for --report-only).
show_last_report() {
    local report
    report="$LOG_DIR/ping_report_$(date +%F).log"
    if [[ -r "$report" ]]; then
        tail -n 40 "$report"
    else
        log_err "no report yet for today ('$report')"
        return 1
    fi
}

# =============================================================================
#  FUNCTIONAL SECTION 5 — Cron automation helper
# =============================================================================

# Resolve a file or directory path to an absolute path (fallback if no realpath).
resolve_abs_path() {
    local target="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath "$target"
    elif [[ -d "$target" ]]; then
        ( cd "$target" && pwd -P )
    else
        local dir base
        dir="$(dirname "$target")"
        base="$(basename "$target")"
        printf '%s/%s\n' "$(cd "$dir" && pwd -P)" "$base"
    fi
}

# Validate cron service and add a self-documented entry to root's crontab that
# runs this script every CRON_MIN minutes. Preserves existing crontab entries.
setup_cron() {
    check_root
    if ! command -v crontab >/dev/null 2>&1; then
        die 1 "'crontab' not found — install cron first (sudo apt install cron)."
    fi

    echo "Checking cron service..."
    if command -v systemctl >/dev/null 2>&1; then
        if ! systemctl is-active --quiet cron 2>/dev/null; then
            echo "  cron is not running; use:  sudo systemctl enable --now cron"
        fi
    else
        echo "  'systemctl' not available; verify that the cron daemon is running."
    fi

    mkdir -p "$LOG_DIR" || die 1 "cannot create log directory '$LOG_DIR'"

    local script_path abs_log_dir cron_args line
    script_path="$(resolve_abs_path "$0")"
    abs_log_dir="$(resolve_abs_path "$LOG_DIR")"

    cron_args="-d $DUR -o \"$abs_log_dir\""
    if [[ -n "$INTERFACE" ]]; then
        cron_args+=" -i \"$INTERFACE\""
    fi
    if [[ -n "$EMAIL" ]]; then
        cron_args+=" -e \"$EMAIL\""
    fi

    line="*/$CRON_MIN * * * * \"$script_path\" $cron_args >> \"$abs_log_dir/cron.log\" 2>&1"

    if { crontab -l 2>/dev/null || true; } | grep -qF "$script_path"; then
        echo "  a cron entry for '$script_path' already exists; skipping."
        crontab -l 2>/dev/null || true
    else
        {
            crontab -l 2>/dev/null || true
            echo "# Ping monitor — auto-added by $script_path"
            echo "$line"
        } | crontab -
        echo "  cron entry added (every $CRON_MIN minutes). Current crontab:"
        crontab -l 2>/dev/null || true
    fi
}

# =============================================================================
#  Usage / argument parsing
# =============================================================================

print_usage() {
    cat <<EOF
$PROGRAM v$VERSION — "report the system if it's being pinged"

USAGE:
  sudo $PROGRAM [options]

OPTIONS:
  -d <secs>       Capture window in seconds (default: $DEFAULT_DUR)
  -i <iface>      Network interface to sniff, or 'any' (default: auto-detect)
  -o <dir>        Directory for dated reports (default: $DEFAULT_LOG_DIR)
  -e <email>      Also email the report to this address (requires mailx)
  --report-only   Show the latest report on record and exit
  --setup-cron    Add a root cron entry to run this script every $CRON_MIN min
  -h, --help      Show this help and exit

EXAMPLES:
  sudo $PROGRAM -d 10                     # 10s capture, auto interface
  sudo $PROGRAM -i eth0 -e admin@x.com    # sniff eth0 and email report
  sudo $PROGRAM --setup-cron              # install the root cron job

NOTES:
  * Must run as root (tcpdump needs CAP_NET_RAW; --setup-cron edits root's crontab).
  * Test it by pinging this host from another machine while a run is active.
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d)
                [[ $# -ge 2 ]] || die 2 "option '-d' requires an argument"
                if [[ ! "$2" =~ ^[1-9][0-9]*$ ]]; then
                    die 2 "'-d' must be a positive integer number of seconds, got '$2'"
                fi
                DUR="$2"; shift 2
                ;;
            -i)
                [[ $# -ge 2 ]] || die 2 "option '-i' requires an argument"
                if [[ ! "$2" =~ ^[A-Za-z0-9][A-Za-z0-9_.:-]*$ ]]; then
                    die 2 "invalid interface name '$2'"
                fi
                INTERFACE="$2"; shift 2
                ;;
            -o)
                [[ $# -ge 2 ]] || die 2 "option '-o' requires an argument"
                if [[ -z "$2" || "$2" == -* ]]; then
                    die 2 "invalid output directory '$2'"
                fi
                LOG_DIR="$2"; shift 2
                ;;
            -e)
                [[ $# -ge 2 ]] || die 2 "option '-e' requires an argument"
                if [[ ! "$2" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
                    die 2 "invalid email address '$2'"
                fi
                EMAIL="$2"; shift 2
                ;;
            --report-only)
                REPORT_ONLY=1; shift
                ;;
            --setup-cron)
                DO_SETUP_CRON=1; shift
                ;;
            -h|--help)
                print_usage; exit 0
                ;;
            *)
                die 2 "unknown option '$1' (see --help)"
                ;;
        esac
    done
}

# =============================================================================
#  Main
# =============================================================================

main() {
    parse_args "$@"

    if [[ "$DO_SETUP_CRON" -eq 1 ]]; then
        setup_cron
        exit 0
    fi
    if [[ "$REPORT_ONLY" -eq 1 ]]; then
        if show_last_report; then
            exit 0
        else
            exit 1
        fi
    fi

    check_root
    check_deps

    # Auto-detect interface unless the user chose one via -i.
    if [[ -z "$INTERFACE" ]]; then
        INTERFACE="$(detect_interface)"
        echo "Using auto-detected interface: $INTERFACE"
    fi
    if [[ "$INTERFACE" != "any" ]]; then
        ip link show "$INTERFACE" >/dev/null 2>&1 \
            || die 1 "interface '$INTERFACE' does not exist or is down"
    fi

    # --- Run the detection window ---
    local basel after pkt_count report_file
    local srcs=()
    report_file="$LOG_DIR/ping_report_$(date +%F).log"
    basel="$(get_icmp_echoreps)"

    trap cleanup EXIT
    RAW_CAPTURE="$(mktemp)" || die 1 "cannot create temp capture file"
    ERR_CAPTURE="$(mktemp)" || die 1 "cannot create temp stderr capture file"

    echo "Capturing ICMP on $INTERFACE for ${DUR}s ..."
    pkt_count="$(capture_pings "$DUR" "$RAW_CAPTURE" "$ERR_CAPTURE")"
    after="$(get_icmp_echoreps)"

    # --- Collect unique source IPs and report ---
    mapfile -t srcs < <(extract_sources "$RAW_CAPTURE")
    write_report "$report_file" "$basel" "$after" "$pkt_count" "${srcs[@]+"${srcs[@]}"}"

    # --- Optional email delivery ---
    if [[ -n "$EMAIL" ]]; then
        send_email "$report_file"
    fi

    echo "Run finished. Reports in: $LOG_DIR/"
    exit 0
}

if [[ "${BASH_SOURCE[0]:-}" == "$0" ]]; then
    main "$@"
fi
