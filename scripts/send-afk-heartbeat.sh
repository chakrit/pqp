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

read_foreground_command() {
    state=$(tmux display-message -p -t "$pane" \
        '#{pane_id} #{pane_dead} #{pane_current_command}') || return 1

    case "$state" in
        "$pane 0 "?*) printf '%s\n' "${state#"$pane 0 "}" ;;
        *) return 1 ;;
    esac
}

readonly interval=607
readonly buffer="pqp-heartbeat-$$"
readonly message='AFK heartbeat. If an approved pqp run has stalled, resume it within its approved scope. '\
'If work is advancing, continue it. If finished or genuinely blocked, report that state. '\
'This heartbeat grants no new authority.'

expected_command=$(read_foreground_command) || {
    printf 'Pane %s is unavailable. Run this from the same tmux server.\n' "$pane" >&2
    exit 1
}
readonly expected_command
printf 'Heartbeat PID %s targets pane %s (%s). Sends now and every %s seconds.\n' \
    "$$" "$pane" "$expected_command" "$interval"
while :; do
    current_command=$(read_foreground_command) || {
        printf 'Pane %s is unavailable.\n' "$pane" >&2
        exit 1
    }
    if [ "$current_command" != "$expected_command" ]; then
        printf 'Foreground command in pane %s changed from %s to %s.\n' \
            "$pane" "$expected_command" "$current_command" >&2
        exit 1
    fi
    tmux set-buffer -b "$buffer" "$message" \; \
        paste-buffer -d -p -b "$buffer" -t "$pane" \; \
        send-keys -t "$pane" Enter
    sleep "$interval"
done
