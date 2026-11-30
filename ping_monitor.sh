#!/bin/bash
# =============================================================================
#  ping_monitor.sh — ICMP / Ping Monitoring & Reporting
# -----------------------------------------------------------------------------
#  CYBR 352 — Bash Scripting Final Project
#
#  Concept: A cron-friendly script that detects when the host is being pinged
#  (ICMP echo request/reply traffic) and writes a dated report of the source
#  IPs that pinged us. Optionally emails the report. Designed to run manually
#  (sudo ./ping_monitor.sh) or from cron.
#
#  Real tools used (not simulated):
#    - tcpdump            actual packet capture on the network interface
#    - /proc/net/snmp     kernel ICMP counters (OutEchoReps delta)
#    - getent / host      DNS resolution of pinger addresses
#
#  Mandatory header for all graded scripts:
#    set -euo pipefail   (below) — exit on error, treat unset vars as errors,
#    fail the pipeline if any command in it fails.
# =============================================================================

set -euo pipefail

# --- Configuration (no hardcoded paths — all in variables) -------------------
readonly PROGRAM="$(basename "$0")"
readonly VERSION="1.0.0"
readonly DEFAULT_DUR=5                       # seconds of capture by default
readonly DEFAULT_LOG_DIR="logs"              # where dated reports are stored
readonly CRON_MIN=5                          # default cron interval (minutes)
readonly SNMP_FILE="/proc/net/snmp"          # kernel ICMP/net counters
DUR="$DEFAULT_DUR"
LOG_DIR="$DEFAULT_LOG_DIR"
INTERFACE=""                                 # empty => auto-detect
EMAIL=""                                     # empty => no email report
DO_SETUP_CRON=0
REPORT_ONLY=0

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

# =============================================================================
#  FUNCTIONAL SECTION 1 — Dependency & privilege checks
# =============================================================================

# tcpdump requires root (or CAP_NET_RAW). Refuse to run otherwise.
check_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        die 1 "must run as root (sudo) so tcpdump can capture packets."
    fi
}

# Verify every external command we rely on is installed before doing any work.
check_deps() {
    local missing=0 cmd
    for cmd in tcpdump grep sed awk date ip hostname; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_err "required command not found: '$cmd'"
            missing=1
        fi
    done
    if [[ "$missing" -eq 1 ]]; then
        die 1 "install missing tools, e.g.:  sudo apt install tcpdump net-tools dnsutils"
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
# fall back through common Kali/VM names. User can override with -i.
detect_interface() {
    local iface="" candidate

    iface="$(ip route show default 2>/dev/null | \
        awk '{ for (i=1; i<=NF; i++) if ($i=="dev") { print $(i+1); exit } }')"

    if [[ -z "$iface" ]]; then
        for candidate in eth0 ens33 enp0s3 enp0s8 eth1; do
            if ip link show "$candidate" >/dev/null 2>&1; then
                iface="$candidate"
                break
            fi
        done
    fi

    if [[ -z "$iface" ]]; then
        die 1 "could not auto-detect a network interface; use '-i <interface>'"
    fi
    echo "$iface"
}

# =============================================================================
#  FUNCTIONAL SECTION 3 — ICMP detection
# =============================================================================

# Read the current OutEchoReps counter (= echo replies we have sent, which only
# happens when someone pinged us). Returns 0 on failure so set -e is not tripped.
get_icmp_echoreps() {
    if [[ ! -r "$SNMP_FILE" ]]; then
        log_err "/proc/net/snmp not readable — cannot read ICMP counters."
        echo 0
        return 0
    fi
    awk '
        /^ICMP:/ && !got {
            split($0, a, ":"); n = split(a[2], h, " ");
            for (j = 1; j <= n; j++) if (h[j] == "OutEchoReps") { idx = j; got = 1; break }
            next
        }
        /^ICMP:/ && got {
            split($0, a, ":"); split(a[2], v, " ");
            print (idx ? v[idx] : 0); exit
        }
    ' "$SNMP_FILE"
}

# Capture *inbound* ICMP echo requests for $1 seconds on $INTERFACE, write the
# raw tcpdump output to $2, and echo the number of packets seen.
#   BPF: "inbound" = traffic coming TO us; icmptype 8 = echo request (a ping).
capture_pings() {
    local secs="$1" out="$2"
    # timeout stops tcpdump after the window; || true absorbs its exit status.
    timeout --signal=INT "$secs" \
        tcpdump -i "$INTERFACE" -n -tt                                     \
            "inbound and (icmp[icmptype] == 8 or icmp[icmptype] == 0)" \
            >"$out" 2>/dev/null || true
    wc -l < "$out"
}

# Pull the unique IPv4 source addresses from a raw tcpdump capture. For an
# inbound ICMP echo request (type 8) the source is whoever pinged us. Echo
# replies (type 0, icmp-echoreply) only occur inbound when *we* ping someone,
# so they are excluded from the "who pinged us" list.
extract_sources() {
    local raw="$1"
    sed -nE 's/^.*[[:space:]]IP ([0-9]{1,3}(\.[0-9]{1,3}){3}) > .*ICMP echo request.*/\1/p' \
        "$raw" | sort -u
}

# =============================================================================
#  FUNCTIONAL SECTION 4 — Reporting
# =============================================================================

# Resolve a name for a pinger IP (best effort; empty string if it fails).
resolve_name() {
    local ip="$1"
    getent hosts "$ip" 2>/dev/null | awk '{ print $2; exit }'
}

# Write a full run report (normal or "no ping" case) into today's log file.
write_report() {
    local when total src_count
    local src_ips=("${!1}")          # array of unique pinger IPs
    local baseline="$2" after="$3" pings_seen="$4"

    when="$(date '+%Y-%m-%d %H:%M:%S %Z')"
    mkdir -p "$LOG_DIR" || die 1 "cannot create log directory '$LOG_DIR'"
    local report="$LOG_DIR/ping_report_$(date +%F).log"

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
    mailx -s "Ping Monitor report: $(hostname)" "$EMAIL" < "$report" \
        && echo "Emailed report to $EMAIL" || log_err "failed to email report"
}

# Show the most recent entry already on record (for --report-only).
show_last_report() {
    local report="$LOG_DIR/ping_report_$(date +%F).log"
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

# Validate cron service and add a self-documented entry that runs this script
# every CRON_MIN minutes. Preserves any existing crontab entries.
setup_cron() {
    echo "Checking cron service..."
    if ! systemctl is-active --quiet cron 2>/dev/null; then
        echo "  cron is not running; use:  sudo systemctl enable --now cron"
    fi
    local script_path
    script_path="$(realpath "$0")"
    local line="*/$CRON_MIN * * * * /usr/bin/sudo $script_path -d $DUR -o \"$LOG_DIR\" >> $LOG_DIR/cron.log 2>&1"
    # shellcheck disable=SC2143   # guard against the entry already existing
    if crontab -l 2>/dev/null | grep -qF "$script_path"; then
        echo "  a cron entry for '$script_path' already exists; skipping."
        crontab -l 2>/dev/null
    else
        ( crontab -l 2>/dev/null; echo "# Ping monitor — auto-added by $script_path"; \
          echo "$line" ) | crontab -
        echo "  cron entry added (every $CRON_MIN minutes). Current crontab:"
        crontab -l 2>/dev/null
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
  -d <secs>   Capture window in seconds (default: $DEFAULT_DUR)
  -i <iface>  Network interface to sniff (default: auto-detect)
  -o <dir>    Directory for dated reports (default: $DEFAULT_LOG_DIR)
  -e <email>  Also email the report to this address (requires mailx)
  --report-only   Show the latest report on record and exit
  --setup-cron    Add a cron entry to run this script every $CRON_MIN min
  -h, --help      Show this help and exit

EXAMPLES:
  sudo $PROGRAM -d 10                     # 10s capture, auto interface
  sudo $PROGRAM -i eth0 -e admin@x.com    # sniff eth0 and email report
  sudo $PROGRAM --setup-cron              # install the cron job

NOTES:
  * Must run as root (tcpdump needs CAP_NET_RAW).
  * Test it by pinging this host from another machine while a run is active.
EOF
}

parse_args() {
    local opt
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
                if [[ ! "$2" =~ ^[A-Za-z0-9_.]+$ ]]; then
                    die 2 "invalid interface name '$2'"
                fi
                INTERFACE="$2"; shift 2
                ;;
            -o)
                [[ $# -ge 2 ]] || die 2 "option '-o' requires an argument"
                LOG_DIR="$2"; shift 2
                ;;
            -e)
                [[ $# -ge 2 ]] || die 2 "option '-e' requires an argument"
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
        show_last_report
        exit $?
    fi

    check_root
    check_deps

    # Auto-detect interface unless the user chose one via -i.
    if [[ -z "$INTERFACE" ]]; then
        INTERFACE="$(detect_interface)"
        echo "Using auto-detected interface: $INTERFACE"
    fi
    ip link show "$INTERFACE" >/dev/null 2>&1 \
        || die 1 "interface '$INTERFACE' does not exist or is down"

    # --- Run the detection window ---
    # 'raw' is intentionally global so the EXIT trap can remove it later.
    local basel after pkt_count
    basel="$(get_icmp_echoreps)"
    raw="$(mktemp)" || die 1 "cannot create temp capture file"
    trap 'rm -f "$raw"' EXIT

    echo "Capturing ICMP on $INTERFACE for ${DUR}s ..."
    pkt_count="$(capture_pings "$DUR" "$raw")"
    after="$(get_icmp_echoreps)"

    # --- Collect unique source IPs and report ---
    mapfile -t srcs < <(extract_sources "$raw")
    write_report "srcs[@]" "$basel" "$after" "$pkt_count"

    # --- Optional email delivery ---
    if [[ -n "$EMAIL" ]]; then
        send_email "$LOG_DIR/ping_report_$(date +%F).log"
    fi

    echo "Run finished. Reports in: $LOG_DIR/"
    exit 0
}

main "$@"