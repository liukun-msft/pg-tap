# VHS demo script — generate an animated GIF via `vhs docs/demo.tape`
Output docs/demo.gif

Set FontSize 14
Set Width 1200
Set Height 720
Set Theme "Catppuccin Mocha"
Set Padding 16

Type "pg-tap proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --slow-ms 80 --record session.jsonl --tui"
Enter
Sleep 2s

# Switch between the 4 interactive TUI views
Type "2"
Sleep 2s
Type "s"
Sleep 1.5s
Type "3"
Sleep 2s
Type "4"
Sleep 2s
Type "1"
Sleep 1.5s

# Filter live queries
Type "/"
Type "orders"
Enter
Sleep 2s
Escape
Sleep 1s

# Show help overlay then quit
Type "?"
Sleep 2s
Escape
Type "q"
Sleep 1s

# Run offline CI analysis report
Type "pg-tap analyze session.jsonl --fail-on-n-plus-one --max-p99-ms 200"
Enter
Sleep 3s
