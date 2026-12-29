# VHS demo script — generate an animated GIF via `vhs docs/demo.tape`
Output docs/demo.gif

Set Shell "bash"
Set FontSize 13
Set Width 1120
Set Height 660
Set Framerate 15
Set Theme "Catppuccin Mocha"
Set Padding 14

Hide
Type "rm -f session.jsonl && python3 docs/demo-traffic.py >/tmp/demo-traffic.log 2>&1 &"
Enter
Type "clear"
Enter
Sleep 400ms
Show

Type "pg-tap proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --slow-ms 80 --record session.jsonl --tui"
Enter
Sleep 3.5s

# Inspect Live Queries + bind parameter reconstruction in Query Inspector
Type "k"
Sleep 400ms
Type "k"
Sleep 1.2s

# Switch to [2] Top Fingerprints and cycle sort (Total -> P99)
Type "2"
Sleep 2s
Type "s"
Sleep 1.5s

# Switch to [3] Alerts (N+1, Slow Query, Error)
Type "3"
Sleep 2.5s

# Switch to [4] Connections & Transactions
Type "4"
Sleep 2.2s

# Return to [1] Live Queries and demonstrate real-time '/' filtering
Type "1"
Sleep 800ms
Type "/"
Type "orders"
Enter
Sleep 1.8s
Escape
Sleep 600ms

# Toggle '?' help overlay then exit TUI
Type "?"
Sleep 1.5s
Escape
Sleep 400ms
Type "q"
Sleep 1s

# Run offline CI analysis report with N+1 / P99 quality gates
Type "pg-tap analyze session.jsonl --top 5 --fail-on-n-plus-one --max-p99-ms 100"
Enter
Sleep 3.5s
