#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# An explicit system-wide power-profiles-daemon hold for one desktop run.
set -euo pipefail

if (( $# == 0 )) || [[ $1 == --help || $1 == -h ]]; then
  echo "usage: $0 DESKTOP-COMMAND [ARG ...]"
  echo "Request the host performance profile for the duration of the command."
  exit 0
fi

if ! command -v powerprofilesctl >/dev/null; then
  echo "powerprofilesctl unavailable. Run the desktop command directly to keep the current profile." >&2
  exit 2
fi
before=$(powerprofilesctl get)
if [[ $before == performance ]]; then
  exec "$@"
fi
holds=$(powerprofilesctl list-holds)
if [[ -n $holds ]]; then
  echo "Another application holds a power profile. Run the desktop command directly to keep it." >&2
  exit 2
fi

# On some systems releasing a hold selects balanced even if we started
# in power-saver. Only repair that transition if the hold was still active
# at command exit and another client has not requested a different profile.
state=$(mktemp -d)
restore_profile() {
  local current other
  if [[ -e $state/active && $before == power-saver ]] &&
      current=$(powerprofilesctl get) && [[ $current == balanced ]] &&
      other=$(powerprofilesctl list-holds) && [[ -z $other ]]; then
    powerprofilesctl set power-saver || echo "Check the host power profile after exit." >&2
  fi
  rm -f -- "$state/active"
  rmdir -- "$state"
}
trap restore_profile EXIT

echo "Requesting host performance mode for this session (previously $before)." >&2
# Give the hold and desktop their own process group. The terminal can
# interrupt this wrapper, or a supervisor can signal only its PID.
# End option parsing before the child command. In particular, systemd-run
# uses -p for scope properties while powerprofilesctl uses it for profiles.
setsid powerprofilesctl launch --profile performance --appid org.cider.desktop \
  --reason "Cider desktop" -- "$BASH" -c '
    state=$1
    shift
    check_profile() {
      if [[ $(powerprofilesctl get) == performance ]]; then
        : > "$state/active"
      fi
    }
    trap check_profile EXIT
    # TERM also reaches the desktop directly. Wait for it and check the
    # profile before powerprofilesctl drops the hold.
    trap : TERM
    "$@"
  ' cider-desktop "$state" "$@" <&0 &
pid=$!
stop_session() {
  trap '' INT TERM HUP
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  wait "$pid" || true
  exit "$1"
}
trap 'stop_session 130' INT
trap 'stop_session 143' TERM
trap 'stop_session 129' HUP
wait "$pid"
