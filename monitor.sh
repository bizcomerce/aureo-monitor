#!/usr/bin/env bash
# AUREO external monitor (runs on GitHub Actions, independent of the Beohosting account).
# Only anonymous GETs of public pages. No cookies, no POST, no -L. Secrets arrive via env; nothing secret is ever echoed.
# Env: BASE (https origin), NTFY_BASE (secret prefix of three ntfy.sh topics: -alert, -hb collector, -mon monitor),
#      CANARY_PATH (B0 deny URL), KEYLESS_PATH (P0-6 keyless 400 URL), CART_EN/CART_IT/CHK_EN/CHK_IT (paths),
#      DRILL_CART_PATH / DRILL_HB_BASE / DRILL_MON_BASE (drill overrides, empty in production).
set -u
UA="AUREO-Synthetic/1.0 (external-gh)"
BASE=${BASE:-https://aureo-collection.com}
CART_EN=${CART_EN:-/cart/}; CART_IT=${CART_IT:-/it/cart-it/}; CHK_EN=${CHK_EN:-/checkout/}; CHK_IT=${CHK_IT:-/it/checkout-it/}
[ -n "${DRILL_CART_PATH:-}" ] && CART_EN=$DRILL_CART_PATH
NTFY=https://ntfy.sh
: "${NTFY_BASE:?NTFY_BASE missing}"; : "${HB_PATH:?HB_PATH missing}"
ALERT_T="${NTFY_BASE}-alert"; HB_T="${DRILL_HB_BASE:-$NTFY_BASE}-hb"; MON_T="${NTFY_BASE}-mon"
FAILS=(); NOTES=(); SHED=(); SIDE=$(mktemp)   # checks run in $(...) subshells: they report shed/notes through this file
note() { echo "$1 $2" >>"$SIDE"; }
# duplicate-run guard: native schedule and the external scheduler may both fire; skip when a full run completed in the last 150 s
if [ -z "${DRILL_MON_BASE:-}" ] && [ "${FORCE_RUN:-}" != 1 ]; then
  lastmon=$(curl -sS -m 15 "$NTFY/$MON_T/json?poll=1&since=3m" 2>/dev/null | jq -r 'select(.event=="message")|.time' 2>/dev/null | tail -1)
  if [ -n "$lastmon" ] && [ $(( $(date +%s) - lastmon )) -lt 150 ]; then echo "duplicate run guard: last run $(( $(date +%s) - lastmon )) s ago, skipping"; exit 0; fi
fi
ts() { date -u +%FT%TZ; }

# fetch <path> [nocache] -> sets F_CODE F_TTFB F_TOTAL F_LOC F_BYTES F_MARK F_CHAL F_WALL F_L3 F_GATE F_SERVER F_ORIGIN F_CLASS
#   F_HEAD40, and overwrites $LASTF with a safe fingerprint of this response (no path, no Location, no body; see diag below)
# Origin evidence = LiteSpeed/PHP/X-Aureo headers or WordPress markers. Normal responses keep `Server: LiteSpeed` through the
# hoster's openresty front; the Imunify WebShield challenge (2026-10-09, run #154) is answered by openresty itself (~12 KB, 200).
# Cloudflare can also answer before the shop with a ~12 KB "One moment, please" / "Just a moment" interstitial (run #606,
# 2026-11-18). Treat only a recognisable Cloudflare interstitial as a 200 challenge; an arbitrary Cloudflare 200 remains unknown.
# F_CLASS: origin | challenge (recognised openresty/Cloudflare challenge, no origin evidence) |
#          proxy_5xx (openresty/Cloudflare 5xx = backend unreachable) |
#          transport (no HTTP response) | unknown (anything else: neither provably the shop nor a recognised challenge)
#   $LASTX gets a second, safe diagnostic line for a challenge/unknown response only (see xdiag below): connection facts, header NAMES,
#   Content-Type/Date, cookie NAMES, a sanitised <title> and a few boolean body markers. Never a header value beyond those, never a body.
LASTF=$(mktemp); LASTX=$(mktemp)
san() { tr -cd 'A-Za-z0-9._,/+:=-' | cut -c1-"${1:-60}"; }   # allow-list filter for anything the remote side controls
fetch() {
  local h b nc=(); h=$(mktemp); b=$(mktemp); [ "${2:-}" = nocache ] && nc=(-H 'Cache-Control: no-cache' -H 'Pragma: no-cache')
  local w; w=$(curl -sS -m "${FETCH_MAX:-20}" -A "$UA" "${nc[@]}" -o "$b" -D "$h" -w '%{http_code} %{time_starttransfer} %{time_total} %{remote_ip} %{http_version} %{time_connect} %{time_appconnect}' "$BASE$1" 2>/dev/null) || w="000 0 ${FETCH_MAX:-20} - - 0 0"
  read -r F_CODE F_TTFB F_TOTAL F_RIP F_HV F_TCONN F_TTLS <<<"$w"
  F_LOC=$(tr -d '\r' <"$h" | sed -n 's/^[Ll]ocation: *//p' | head -1)
  F_WALL=$(tr -d '\r' <"$h" | sed -n 's/^[Xx]-[Aa]ureo-[Ww]all: *//p' | head -1)
  F_L3=$(tr -d '\r' <"$h" | sed -n 's/^[Xx]-[Aa]ureo-[Ll]3: *//p' | head -1)
  F_GATE=$(tr -d '\r' <"$h" | sed -n 's/^[Xx]-[Aa]ureo-[Gg]ate: *//p' | head -1)
  F_SERVER=$(tr -d '\r' <"$h" | sed -n 's/^[Ss]erver: *//p' | tail -1 | tr -cd 'A-Za-z0-9./_ -' | tr ' ' '_' | cut -c1-32)
  F_BYTES=$(wc -c <"$b"); F_MARK=0; grep -qE 'aureo-page-cart|woocommerce-cart' "$b" && F_MARK=1
  F_CHAL=0; [ "$F_BYTES" -lt 3000 ] && grep -q 'aureo_fv' "$b" && F_CHAL=1   # static Filter Shield 2A challenge page (~1 KB, sets aureo_fv)
  F_HEAD40=$(head -c 40 "$b" | tr -d '\r\n ')
  F_ORIGIN=0
  { tr -d '\r' <"$h" | grep -qiE '^(x-litespeed-[a-z-]+|x-aureo-[a-z0-9-]+|x-powered-by: *php)'; } && F_ORIGIN=1
  case "$F_SERVER" in [Ll]ite[Ss]peed*) F_ORIGIN=1;; esac
  grep -qE '/wp-content/|/wp-includes/|woocommerce' "$b" && F_ORIGIN=1
  F_HOST_CHAL=0
  case "$F_SERVER:$F_CODE" in
    [Cc]loudflare*:200) grep -qiE '<title[^>]*>[^<]*(one moment|just a moment)|cdn-cgi/challenge-platform|cf-chl-' "$b" && F_HOST_CHAL=1;;
    [Cc]loudflare*:403|[Cc]loudflare*:429) F_HOST_CHAL=1;;
  esac
  if [ "$F_CODE" = 000 ]; then F_CLASS=transport; elif [ "$F_ORIGIN" = 1 ]; then F_CLASS=origin
  elif [ "$F_HOST_CHAL" = 1 ]; then F_CLASS=challenge
  else case "$F_SERVER:$F_CODE" in [Oo]pen[Rr]esty*:200|[Oo]pen[Rr]esty*:403|[Oo]pen[Rr]esty*:429) F_CLASS=challenge;;
    [Oo]pen[Rr]esty*:5??|[Cc]loudflare*:5??) F_CLASS=proxy_5xx;; *) F_CLASS=unknown;; esac; fi
  local lc=none; case "$F_LOC" in '') ;; */cart/|*/cart-it/|*/cart/\?*|*/cart-it/\?*) lc=cart;; "$BASE"*|/*) lc=same-host;; *) lc=external;; esac
  printf 'http=%s server=%s origin=%s class=%s loc=%s bytes=%s sha8=%s ttfb=%s\n' "$F_CODE" "${F_SERVER:-none}" "$F_ORIGIN" "$F_CLASS" \
    "$lc" "$F_BYTES" "$(sha256sum "$b" | cut -c1-8)" "$F_TTFB" >"$LASTF"
  case "$F_CLASS" in challenge|unknown)   # extra evidence for the next incident, only when the response is not provably the shop
    local hb fl=; hb=$(head -c 6000 "$b" | tr -c 'A-Za-z0-9_.<>/=-' ' ')
    for w in imunify360 captcha aureo_fv reload '<script'; do printf '%s' "$hb" | grep -qiF -- "$w" && fl+="${w#<},"; done
    printf 'rip=%s hv=%s tconn=%s ttls=%s ctype=%s date=%s hdrs=%s cookies=%s title=%s flags=%s\n' \
      "$(printf %s "${F_RIP:--}" | san 45)" "$(printf %s "${F_HV:--}" | san 6)" "${F_TCONN:-0}" "${F_TTLS:-0}" \
      "$(tr -d '\r' <"$h" | sed -n 's/^[Cc]ontent-[Tt]ype: *//p' | head -1 | tr ' ' '_' | san 40)" \
      "$(tr -d '\r' <"$h" | sed -n 's/^[Dd]ate: *//p' | head -1 | tr ' ' '_' | san 40)" \
      "$(tr -d '\r' <"$h" | sed -n 's/^\([A-Za-z0-9-]\{1,40\}\):.*/\1/p' | tr 'A-Z' 'a-z' | sort -u | paste -sd, - | san 300)" \
      "$(tr -d '\r' <"$h" | sed -n 's/^[Ss]et-[Cc]ookie: *\([A-Za-z0-9_.-]\{1,40\}\)=.*/\1/p' | sort -u | paste -sd, - | san 120)" \
      "$(grep -io '<title>[^<]*' "$b" | head -1 | cut -c8-70 | tr ' ' '_' | san 60)" "${fl%,}" >"$LASTX";; esac
  rm -f "$h" "$b"
}
# control: two GETs of a public static file, with the monitor UA and with a browser-shaped UA. Run only when a run is inconclusive;
# tells a per-UA rule from a per-IP block (same response for both = the runner IP, not the UA).
control() { local who ua
  for who in monitor-ua browser-ua; do
    case $who in monitor-ua) ua=$UA;; *) ua="Mozilla/5.0 (X11; Linux x86_64) AUREO-Synthetic-control/1.0";; esac
    ( UA=$ua; fetch /robots.txt; printf 'control robots.txt %s http=%s server=%s origin=%s class=%s bytes=%s ttfb=%s\n' "$who" "$F_CODE" "${F_SERVER:-none}" "$F_ORIGIN" "$F_CLASS" "$F_BYTES" "$F_TTFB" )
  done; }
over() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0>b+0)}'; }

# each check echoes "" on pass or a short reason on fail
c_cart()  { fetch "$1"; [ -n "$F_WALL" ] && { echo "wall_denied_transactional"; return; }
  # the cart UI may answer the cart page with a same-site redirect that opens the bag over the shop; that is healthy
  # only when the page it leads to renders (followed once, same checks minus the cart marker)
  if [ "$F_CODE" = 302 ] || [ "$F_CODE" = 303 ]; then
    case "$F_LOC" in "$BASE"/*aureo-bag=open*) ;; *) echo "cart_http_$F_CODE"; return;; esac
    fetch "${F_LOC#"$BASE"}"; [ -n "$F_WALL" ] && { echo "wall_denied_transactional"; return; }
    [ "$F_CODE" = 200 ] || { echo "cart_bag_http_$F_CODE"; return; }
    [ "$F_BYTES" -ge 2000 ] || { echo "cart_bag_small"; return; }
    over "$F_TTFB" 10 && { echo "cart_slow"; return; }; note S "${F_GATE:-}"; return
  fi
  [ "$F_CODE" = 200 ] || { echo "cart_http_$F_CODE"; return; }
  [ "$F_BYTES" -ge 2000 ] || { echo "cart_small"; return; }
  [ "$F_MARK" = 1 ] || { echo "cart_marker_missing"; return; }
  over "$F_TTFB" 10 && { echo "cart_slow"; return; }; note S "${F_GATE:-}"; }
c_chk()   { fetch "$1"; [ -n "$F_WALL" ] && { echo "wall_denied_transactional"; return; }
  case "$F_CODE" in 301|302|303|307|308) ;; *) echo "checkout_http_$F_CODE"; return;; esac
  # an empty-cart checkout redirects to the cart, or (cart UI with the bag over the shop) to the shop: same site only
  case "$F_LOC" in */cart/|*/cart-it/|*cart*) ;; "$BASE"/shop/*|"$BASE"/*/shop-*) ;; *) echo "checkout_redirect_not_cart"; return;; esac
  over "$F_TTFB" 10 && { echo "checkout_slow"; return; }; }
c_l3()    { fetch "$KEYLESS_PATH"; [ "$F_CODE" = 400 ] || { echo "l3_keyless_http_$F_CODE"; return; }
  [ -n "$F_L3" ] || { echo "l3_header_missing"; return; }; note S "L3:$F_L3"; }
c_b0_present() { fetch "$CANARY_PATH"; [ "$F_CODE" = 503 ] && [ -n "$F_WALL" ] || { echo "b0_not_denying_$F_CODE"; return; }
  over "$F_TTFB" 2 && { echo "b0_slow"; return; }
  c_shop; }
# plain Shop: 200 from the origin (a generic 200, e.g. a hosting challenge page, is not the shop), no wall, not the 2A page
c_shop()  { fetch /shop/; [ "$F_CODE" = 200 ] && [ -z "$F_WALL" ] && [ "$F_CHAL" = 0 ] || { echo "shop_$F_CODE"; return; }
  [ "$F_ORIGIN" = 1 ] || echo "shop_200_not_origin"; }
# B0 removed (plan 21a9d291 G6): the cookieless filtered canary must reach the app. 200 with a real page, or the designed F cap
# (429 shed-F / L3 header). Never deny-expensive, never a 503, never the 2A challenge page. A reappearing B0 is its own alert key.
c_b0_absent() { fetch "$CANARY_PATH"
  case "$F_WALL" in deny-expensive*) echo "b0_reappeared_deny_expensive"; return;; esac
  [ "$F_CODE" = 503 ] && { echo "b0_reappeared_503${F_WALL:+_$F_WALL}"; return; }
  [ "$F_CHAL" = 1 ] && { echo "filter_challenge_page_served"; return; }
  case "$F_CODE" in
    200) [ "$F_BYTES" -ge 2000 ] || { echo "filtered_200_small_${F_BYTES}B"; return; }; [ -z "$F_WALL" ] || { echo "filtered_200_wall_$F_WALL"; return; }
         [ "$F_ORIGIN" = 1 ] || { echo "filtered_200_not_origin"; return; };;
    429) case "$F_WALL" in shed-F*) ;; *) [ -n "$F_L3" ] || { echo "filtered_429_unrecognised"; return; };; esac; note S "F429:${F_WALL:-$F_L3}";;
    *) echo "filtered_http_$F_CODE"; return;;
  esac
  over "$F_TTFB" 10 && { echo "filtered_slow"; return; }
  c_shop; }
c_b0()    { if [ "${B0_EXPECT:-present}" = absent ]; then c_b0_absent; else c_b0_present; fi; }
# TLS certificate only (chain + hostname + days left). It says nothing about the shop: application availability is the HTTP checks.
c_tls()   { local host=${BASE#https://} out end d v
  out=$(echo | timeout 15 openssl s_client -servername "$host" -verify_hostname "$host" -connect "$host:443" 2>/dev/null)
  v=$(printf '%s\n' "$out" | sed -n 's/^ *Verify return code: *\([0-9]*\).*/\1/p' | tail -1)
  end=$(printf '%s\n' "$out" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  echo "class=tls verify=${v:-none}" >"$LASTF"
  [ -n "$end" ] || { echo "tls_unreadable"; return; }
  [ "$v" = 0 ] || { echo "tls_verify_failed_${v:-none}"; return; }
  d=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 )); echo "class=tls verify=0 days=$d" >"$LASTF"
  [ "$d" -ge 14 ] || echo "tls_${d}d_left"; note N "tls_days=$d"; }
poll() { curl -sS -m 15 "$NTFY/$1/json?poll=1&since=$2" 2>/dev/null | jq -r 'select(.event=="message") | "\(.time) \(.message)"' 2>/dev/null; }
c_dead()  { # pull-based collector heartbeat: public file holding one epoch, rewritten by the on-host collector every minute
  local p=${DRILL_HB_PATH:-$HB_PATH} ep age; fetch "$p?c=$RANDOM$RANDOM" nocache
  ep=$F_HEAD40; [ "$F_CODE" = 200 ] || ep=; case "$ep" in ''|*[!0-9]*) echo "collector_heartbeat_unreadable"; return;; esac
  age=$(( $(date +%s) - ep )); note N "collector_hb_age_s=$age"; [ "$age" -le 2400 ] || echo "collector_heartbeat_stale_${age}s"; }

[ "${MONITOR_LIB:-}" = 1 ] && return 0 2>/dev/null   # test hook: load the check functions only
pub() { local c i
  if [ "${MONITOR_DRY:-}" = 1 ]; then echo "dry run, not published: [$2] AUREO $1 | ${3:0:240}"; return 0; fi   # drill=dry: rollout check
  for i in 1 2 3; do   # verify the HTTP status: a 429/5xx must never look like a delivered alert
    c=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' -H "Title: AUREO $1" -H "Priority: $2" -d "$3" "$NTFY/$ALERT_T" 2>/dev/null) || c=000
    [ "$c" = 200 ] && { echo "ntfy alert delivery http 200"; return 0; }; echo "ntfy alert delivery http $c (try $i)"; sleep 5; done
  echo "ALERT DELIVERY FAILED"; DELIVERY_FAILED=1; return 1; }
# G5a receipt drill (drill=g5a): one ALERT-drill and one RECOVERED-drill message through the real pub(), priority default (the
# lowest that still sounds/vibrates). No checks and no -mon liveness. The bodies start with "AUREO G5a DRILL", never with ALERT or
# RECOVERED, so the alert state machine below (and the next scheduled run) ignores them. Prints the stored ntfy message ids.
if [ "${G5A_DRILL:-}" = 1 ]; then
  n=${G5A_NONCE:-}; case "$n" in ''|*[!A-Za-z0-9-]*) echo "g5a: nonce missing or invalid"; exit 1;; esac
  q=$(curl -sS -m 10 "$NTFY/v1/account" 2>/dev/null | jq -c '{basis:.limits.basis,limit:.limits.messages,used:.stats.messages,remaining:.stats.messages_remaining}' 2>/dev/null)
  echo "g5a runner ntfy quota before: ${q:-unreadable}"
  pub "G5a DRILL ALERT (test)" default "AUREO G5a DRILL $(ts) $n — test, no action needed (ALERT path)" || exit 1
  sleep "${G5A_GAP:-20}"
  pub "G5a DRILL RECOVERED (test)" default "AUREO G5a DRILL $(ts) $n — test, no action needed (RECOVERED path)" || exit 1
  sleep "${G5A_SETTLE:-3}"; curl -sS -m 15 "$NTFY/$ALERT_T/json?poll=1&since=10m" 2>/dev/null | jq -r --arg n "$n" \
    'select(.event=="message" and (.message|contains($n))) | "g5a stored id=\(.id) time=\(.time) priority=\(.priority // 3) title=\(.title)"'
  exit 0
fi
# Each final failure gets a verdict from the class of the response that failed it (the last fetch of the failing attempt):
#   challenge -> blocked (hosting challenge layer answered, the shop was never asked); unknown -> ambiguous;
#   origin / proxy_5xx / transport / tls / no fingerprint -> confirmed (fail safe: a genuine failure is never downgraded).
VERDS=(); DIAG=(); XDIAG=(); CONTROL=(); SKIPPED=()
# Run deadline: a hanging shop can make every check take 30 s + 20 s + 30 s, so without a budget the job can hit its time
# limit and be cancelled BEFORE the decision below runs, and no alert is sent. A check starts only while less than
# CHECK_BUDGET s (default 240) have passed, and a failure found after the budget is final without its retry. Skipped checks are
# listed in the summary as NOT CHECKED (never as a pass). The decision and the publish therefore always run inside the job limit.
RUN_T0=$(date +%s); budget_left() { [ $(( $(date +%s) - RUN_T0 )) -lt "${CHECK_BUDGET:-240}" ]; }
run() { # name fn arg  (one retry after RETRY_GAP, default 20 s, so a single dropped request never pages)
  local r v c x
  if ! budget_left; then SKIPPED+=("$1"); echo "skip $1 (run deadline ${CHECK_BUDGET:-240} s)"; return; fi
  : >"$LASTF"; : >"$LASTX"; r=$("$2" "${3:-}"); if [ -n "$r" ] && budget_left; then sleep "${RETRY_GAP:-20}"; : >"$LASTF"; : >"$LASTX"; r=$("$2" "${3:-}"); fi
  if [ -z "$r" ]; then echo "pass $1"; return; fi
  c=$(sed -n 's/.*class=\([a-z_0-9]*\).*/\1/p' "$LASTF" | head -1)
  case "$c" in challenge) v=blocked;; unknown) v=ambiguous;; *) v=confirmed;; esac
  FAILS+=("$1:$r"); VERDS+=("$v"); DIAG+=("$1 $r verdict=$v $(head -1 "$LASTF")"); echo "FAIL $1 $r"; echo "diag ${DIAG[${#DIAG[@]}-1]}"
  x=$(head -1 "$LASTX"); [ -n "$x" ] && { XDIAG+=("$1 $x"); echo "xdiag $1 $x"; }; return 0; }

run cart-en c_cart "$CART_EN"; run cart-it c_cart "$CART_IT"
run checkout-en c_chk "$CHK_EN"; run checkout-it c_chk "$CHK_IT"
run p06-l3 c_l3; run b0 c_b0; run tls c_tls; run collector-dead-man c_dead

# Run verdict (per failing check, from the class of the response that failed it):
#   confirmed (shop/origin answered wrongly, 5xx, transport, TLS, ...) -> SALES/WALL ALERT: urgent push + failed run (mail). Unchanged.
#   ambiguous (neither the shop nor a recognised challenge)            -> MONITOR FAILURE, urgent push + failed run. Unchanged.
#   blocked   (only recognised hosting-challenge responses)            -> INCONCLUSIVE: the check could not be made, the shop was not
#     reached. Not a shop failure and NOT a pass: warning annotation, "UNVERIFIED" result in the summary, a silent (min priority) ntfy
#     marker so repeats group into one episode, the run itself succeeds (no "Run failed" mail). After ESC_AFTER s (default 40 min) of
#     an unbroken episode ONE high-priority push says the shop has been unverified for that long (repeated every ESC_REPEAT s, 3 h).
verdict=; case " ${VERDS[*]:-} " in *" confirmed "*) verdict=confirmed;; *" ambiguous "*) verdict=ambiguous;; *" blocked "*) verdict=blocked;; esac
names=$(printf '%s\n' "${FAILS[@]:-}" | sed 's/:.*//' | sort | tr '\n' ',' ); names=${names%,}
key=; [ -n "$names" ] && key="$verdict:$names"
RIP=; if [ -n "$key" ]; then   # runner public IP, only for a failing run (lets a hosting block be put to the hoster with IP + time)
  RIP=$(curl -sS -m 8 https://api.ipify.org 2>/dev/null | head -c 64 | tr -cd '0-9a-fA-F:.')
  case "$RIP" in *.*.*.*|*:*:*) ;; *) RIP=unavailable;; esac; echo "runner_ip=$RIP"; fi
case "$verdict" in blocked|ambiguous)   # two extra GETs of /robots.txt, only when the run could not reach the shop (never during a confirmed failure)
  while IFS= read -r l; do CONTROL+=("$l"); echo "$l"; done < <(control);; esac
rm -f "$LASTF" "$LASTX"
polled=$(poll "$ALERT_T" 6h); now=$(date +%s)
last=$(printf '%s\n' "$polled" | grep -E "^[0-9]+ (ALERT|RECOVERED)" | tail -1); lt=${last%% *}; lm=${last#* }
# Host page: an optional server-side health check may publish "HOST-STORE-DOWN ..." (urgent) to this same topic when the origin
# itself serves 5xx, and "HOST-STORE-RECOVERED ..." afterwards. While that page is unresolved a monitor ALERT is recorded SILENTLY
# (priority min, marker covered=host-store-down, no failed-run mail), so one incident pages once. A covered ALERT is announced
# loudly as soon as the host page is resolved while the monitor still fails; its RECOVERED is silent (the host sends its own).
hl=$(printf '%s\n' "$polled" | grep -E "^[0-9]+ HOST-STORE-(DOWN|RECOVERED)( |$)" | tail -1); HOST_DOWN=0
case "$hl" in *" HOST-STORE-DOWN"*) HOST_DOWN=1;; esac
# A host page covers only while THIS run proved the collector alive (its heartbeat check ran and passed): a server-side
# check that died after paging can never send HOST-STORE-RECOVERED, and must not keep the monitor silent.
case ",$names,${SKIPPED[*]:-}" in *,collector-dead-man,*|*collector-dead-man*) HOST_DOWN=0;; esac
LAST_COVERED=0; case "$lm" in ALERT*" covered=host-store-down "*) LAST_COVERED=1;; esac
# current inconclusive episode: a chain of INCONCLUSIVE/UNVERIFIED markers, each within EP_GAP s (default 40 min) of the previous one and
# of now, not broken by ALERT/RECOVERED/CLEARED. -> start epoch, epoch of the last UNVERIFIED push, epoch of the last marker (0 = none)
read -r EP_START EP_UNV EP_LAST < <(printf '%s\n' "$polled" | awk -v now="$now" -v gap="${EP_GAP:-2400}" '
  $1 ~ /^[0-9]+$/ && $2 ~ /^(ALERT|RECOVERED|INCONCLUSIVE|UNVERIFIED|CLEARED)$/ {
    if ($2 == "INCONCLUSIVE" || $2 == "UNVERIFIED") { if (start == "" || $1 - lastt > gap) { start = $1; unv = "" }; lastt = $1; if ($2 == "UNVERIFIED") unv = $1 }
    else { start = ""; unv = ""; lastt = "" } }
  END { if (start != "" && now - lastt <= gap) print start, unv + 0, lastt; else print "0 0 0" }')
: "${EP_START:=0}" "${EP_UNV:=0}" "${EP_LAST:=0}"
HARD_PUBLISHED=0; RESULT=${key:-ALL PASS}
[ -z "$key" ] && [ ${#SKIPPED[@]} -gt 0 ] && RESULT="NOT CHECKED (run deadline, no failure found in the checks that ran): ${SKIPPED[*]}"
if [ -n "$key" ] && [ "$verdict" = blocked ]; then
  elapsed=0; [ "$EP_START" -gt 0 ] && elapsed=$((now-EP_START))
  RESULT="INCONCLUSIVE - STORE STATUS UNVERIFIED (not a shop failure, not a pass): $key"
  echo "::warning title=AUREO monitor INCONCLUSIVE::The hosting challenge layer answered the monitor; the shop was not reached and its status is UNVERIFIED by this run ($key). Not a shop failure."
  if [ "$EP_START" -gt 0 ] && [ "$elapsed" -ge "${ESC_AFTER:-2400}" ] && { [ "$EP_UNV" -eq 0 ] || [ $((now-EP_UNV)) -ge "${ESC_REPEAT:-10800}" ]; }; then
    pub "MONITOR ACCESS BLOCKED - STORE STATUS UNVERIFIED" high "UNVERIFIED $key the monitor has been unable to reach the shop for $((elapsed/60)) min (hosting challenge layer answers it; not a shop failure, not a pass). runner_ip=$RIP $(ts)"
    echo "inconclusive episode escalated after $((elapsed/60)) min: $key"
  else
    pub "monitor inconclusive" min "INCONCLUSIVE $key runner_ip=$RIP $(ts)" || DELIVERY_FAILED=   # a lost silent marker must not fail the run
    echo "inconclusive recorded (episode $([ "$EP_START" -gt 0 ] && echo "$((elapsed/60)) min old" || echo "new"), silent, no failed-run mail)"
  fi
elif [ -n "$key" ]; then
  detail=; for i in "${!FAILS[@]}"; do detail+="${FAILS[$i]}[${VERDS[$i]}]; "; done
  case "$verdict" in
    confirmed) title="SALES/WALL ALERT"; prio=urgent; msg="ALERT $key $detail$(ts)";;
    ambiguous) title="MONITOR FAILURE - STORE STATUS UNVERIFIED"; prio=urgent
               msg="ALERT $key STORE STATUS UNVERIFIED: the monitor got responses that are neither the shop nor a recognised hosting challenge. $detail runner_ip=$RIP $(ts)";;
    *)         title="MONITOR FAILURE - STORE STATUS UNVERIFIED"; prio=urgent; msg="ALERT $key $detail$(ts)";;   # not reachable: blocked is handled above
  esac
  if [ "$HOST_DOWN" = 1 ]; then prio=min; title="$title (host page already sent)"; msg="ALERT $key covered=host-store-down ${msg#ALERT "$key" }"; fi
  if [ "${lm%% *}" = ALERT ] && [ "${lm#ALERT }" != "$lm" ] && [ "$(echo "$lm" | sed -n 's/^ALERT \([^ ]*\) .*/\1/p')" = "$key" ] && [ $((now-${lt:-0})) -lt 3600 ] \
     && { [ "$LAST_COVERED" = 0 ] || [ "$HOST_DOWN" = 1 ]; }; then
    # same incident already announced within the hour: no new push and no failed run (no mail every 15 min); the run says it is ongoing
    RESULT="ONGOING (alert sent $((now-lt)) s ago): $key"
    echo "alert unchanged, not repeated (last $((now-lt)) s ago)"
    echo "::error title=AUREO monitor ONGOING incident::$key - alert already sent $(( (now-lt)/60 )) min ago; this run did not repeat it."
  elif [ "$HOST_DOWN" = 1 ]; then pub "$title" "$prio" "$msg" || DELIVERY_FAILED=; RESULT="COVERED BY HOST PAGE (HOST-STORE-DOWN unresolved): $key"
    echo "alert recorded silently, host page HOST-STORE-DOWN is unresolved: $key"
  else pub "$title" "$prio" "$msg"; echo "alert published: $key"; HARD_PUBLISHED=1; fi
else
  if [ ${#SKIPPED[@]} -gt 0 ]; then echo "no recovery/clear decision: checks not run before the deadline: ${SKIPPED[*]}"
  elif [ "${lm%% *}" = ALERT ] && [ "$LAST_COVERED" = 1 ]; then pub "RECOVERED" min "RECOVERED all checks pass $(ts)" || DELIVERY_FAILED=; echo "recovery recorded silently (the alert was covered by the host page)"
  elif [ "${lm%% *}" = ALERT ]; then pub "RECOVERED" default "RECOVERED all checks pass $(ts)"; echo "recovery published"
  elif [ "$EP_START" -gt 0 ]; then pub "monitor check restored" min "CLEARED all checks pass $(ts)" || DELIVERY_FAILED=; echo "inconclusive episode cleared (silent)"; fi
fi
# ---- AEP health: AEP availability and Cloudflare-to-origin incidents, AFTER the shop decision. ----
# It never changes the shop verdict, the exit code or the alert state machine above: its messages start with AEP-DOWN,
# AEP-UP, AEP-UNREACHABLE or CF-ORIGIN (never ALERT/RECOVERED/HOST-STORE-), and a failed AEP publish does not fail the run.
#   AEP-DOWN : /health answers but the last state save is older than 45 min, or /health was unreachable in two consecutive
#              runs. Pushed at most once per 6 h while it lasts; AEP-UP (silent) when it is back.
#   CF-ORIGIN: in the Worker's minute series, >= 3 consecutive minutes with Cloudflare 520..526 (no origin answer) at
#              >= 2 % of >= 50 requests. Once per episode (keyed by its first minute). Silent (priority min) while a shop
#              alert or HOST-STORE-DOWN is active this run, so one incident never pages twice. The series is about 35 min
#              behind (Analytics lag + 30-min save): an incident record, not live paging -- the checks above page live.
# The key reaches curl through -K - (stdin), never as an argument.
if [ -n "${AEP_HEALTH_URL:-}" ] && [ -n "${AEP_HEALTH_KEY:-}" ] && [ "${MONITOR_DRY:-}" != 1 ]; then
  apub() { local keep=${DELIVERY_FAILED:-}; pub "$@"; DELIVERY_FAILED=$keep; }
  ah=$(printf 'url = "%s/health?k=%s"\n' "${AEP_HEALTH_URL%/}" "$AEP_HEALTH_KEY" | curl -sS -m 10 -w '\n%{http_code}' -K - 2>/dev/null) || ah=$'\n000'
  acode=${ah##*$'\n'}; abody=${ah%$'\n'*}; aage=
  [ "$acode" = 200 ] && { asv=$(printf '%s' "$abody" | sed -n 's/.*"savedAt":\([0-9]*\).*/\1/p'); [ -n "$asv" ] && aage=$(( (now*1000 - asv) / 60000 )); }
  alast=$(printf '%s\n' "$polled" | grep -E "^[0-9]+ AEP-(DOWN|UP)( |$)" | tail -1)
  adown_recent=$(printf '%s\n' "$polled" | awk -v t=$((now-21600)) '$1>=t && $2=="AEP-DOWN"' | tail -1)
  aunr_prev=$(printf '%s\n' "$polled" | awk -v t=$((now-2700)) '$1>=t && $2=="AEP-UNREACHABLE"' | tail -1)
  adown=0; awhy=
  if [ "$acode" != 200 ]; then
    if [ -n "$aunr_prev" ]; then adown=1; awhy="health unreachable twice (http $acode)"; else apub "AEP check" min "AEP-UNREACHABLE http $acode $(ts)"; echo "AEP health unreachable once (http $acode): recorded silently"; fi
  elif [ -z "$aage" ] || [ "$aage" -gt 45 ]; then adown=1; awhy="last state save ${aage:-unknown} min ago (cron stopped?)"; fi
  if [ "$adown" = 1 ]; then
    if [ -z "$adown_recent" ]; then apub "AEP DOWN" default "AEP-DOWN $awhy $(ts)"; echo "AEP down published: $awhy"; else echo "AEP down, already announced within 6 h: $awhy"; fi
  elif [ "$acode" = 200 ] && [ "${alast#* }" != "${alast#* AEP-DOWN}" ]; then apub "AEP back" min "AEP-UP state saved ${aage} min ago $(ts)"; echo "AEP back (silent)"; fi
  if [ "$acode" = 200 ]; then
    aep=$(printf '%s' "$abody" | sed -n 's/.*"series":\[\(\[[0-9,null]*\]\(,\[[0-9,null]*\]\)*\)\].*/\1/p' | sed 's/\],\[/\n/g; s/[][]//g' | \
      awk -F, '{ m=$1; r=$2+0; e=$4+$5+$6; bad=(r>=50 && e*100>=2*r)
                 if (bad && run>0 && m==pm+1) { run++; s+=e; q+=r } else if (bad) { run=1; f=m; s=e; q=r } else run=0
                 if (run>=3) { bf=f; bl=run; bs=s; bq=q }
                 pm=m }
               END { if (bl) print bf, bl, bs, bq }')
    if [ -n "$aep" ]; then
      read -r af an asum areq <<<"$aep"
      if printf '%s\n' "$polled" | grep -q " CF-ORIGIN $af "; then echo "CF-ORIGIN episode $af already recorded"
      else
        aprio=default; [ -n "$key" ] && aprio=min; [ "$HOST_DOWN" = 1 ] && aprio=min
        apub "Cloudflare-to-origin errors" "$aprio" "CF-ORIGIN $af $(date -u -d @$((af*60)) +%FT%TZ) ${an} min, ${asum} x 52x of ${areq} requests (no origin answer); origin 5xx and shop checks reported separately"
        echo "CF-ORIGIN episode published ($aprio): $af"; fi
    fi
  fi
  note N "aep_health_http=$acode aep_save_age_min=${aage:-?}"
fi
# monitor liveness for the on-host dead-man (published only when the run completed)
[ -z "${DRILL_MON_BASE:-}" ] && curl -sS -m 10 -o /dev/null -d "ok $(ts)" "$NTFY/$MON_T"
while read -r k v; do case "$k" in S) SHED+=("$v");; N) NOTES+=("$v");; esac; done <"$SIDE"; rm -f "$SIDE"
{ echo "### AUREO external monitor $(ts)"; echo "result: $RESULT"; echo "shed/gate: ${SHED[*]:-n/a}"; echo "${NOTES[*]:-}"
  [ ${#SKIPPED[@]} -gt 0 ] && echo "NOT CHECKED (run deadline): ${SKIPPED[*]}"
  [ -n "$key" ] && { echo "runner_ip: $RIP"; printf -- '- %s\n' "${DIAG[@]}"; [ ${#XDIAG[@]} -gt 0 ] && printf -- '- xdiag %s\n' "${XDIAG[@]}"
    [ ${#CONTROL[@]} -gt 0 ] && printf -- '- %s\n' "${CONTROL[@]}"; }; } >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
[ "${MONITOR_DRY:-}" = 1 ] && { echo "dry run result: $RESULT (exit 0: no publish, no failed-run mail)"; exit 0; }
# The run fails (GitHub "Run failed" mail) only when a NEW confirmed/ambiguous alert was pushed this run, or an alert could not be delivered.
[ "$HARD_PUBLISHED" = 0 ] && [ -z "${DELIVERY_FAILED:-}" ]
