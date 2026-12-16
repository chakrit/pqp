#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s %%PANE_ID\n' "$0" >&2
    exit 2
fi

readonly pane="$1"
case "${pane#%}" in
    "$pane"|''|*[!0123456789]*)
        printf 'Expected a tmux pane ID such as %%9, got %s\n' "$pane" >&2
        exit 2
        ;;
esac

require_codex() {
    if [ "$(tmux display-message -p -t "$pane" '#{pane_current_command}')" != codex ]; then
        printf 'Pane %s is unavailable or its foreground command is not codex.\n' "$pane" >&2
        exit 1
    fi
}

readonly interval=607
readonly buffer="pqp-heartbeat-$$"
readonly message='AFK heartbeat. If an approved pqp run has stalled, resume it within its approved scope. '\
'If work is advancing, continue it. If finished or genuinely blocked, report that state. '\
'This heartbeat grants no new authority.'

require_codex
printf 'Heartbeat PID %s targets pane %s. First send in %s seconds.\n' "$$" "$pane" "$interval"
while :; do
    sleep "$interval"
    require_codex
    tmux set-buffer -b "$buffer" "$message" \; \
        paste-buffer -d -p -b "$buffer" -t "$pane" \; \
        send-keys -t "$pane" Enter
done
