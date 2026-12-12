# The GIF shows only the live command. Hidden, it replays the bundled pcaps
# through `cli pcap` at a slow pace, so no capture device or root is needed.
# Pcaps are concatenated by keeping only the first 24-byte header; GNU
# `split --filter` sends them 512 bytes at a time.
# Build without tcp-uptime, then record from the repo root:
#   cargo build --release --example cli -p huginn-net --features db,tcp-syn,tcp-syn-ack,tcp-mtu,http-p0f-request,http-p0f-response,tls-stable-v1
#   vhs scripts/demo.tape

Output scripts/demo.gif

Set Shell "bash"
Set FontFamily "DejaVu Sans Mono"
Set FontSize 16
Set Width 1760
Set Height 700
Set Padding 32
Set Margin 16
Set MarginFill "#11111b"
Set BorderRadius 14
Set WindowBar Colorful
Set WindowBarSize 38
Set Theme "Catppuccin Mocha"
Set LineHeight 1.15
Set TypingSpeed 4ms
Set Framerate 20

Hide
Type "export PATH=$PWD/target/release/examples:$PATH"
Enter
Type "export PS1='huginn $ '"
Enter
Type "set +m"
Enter
Type "sudo() {"
Enter
Type "  unset RUST_LOG RUST_BACKTRACE"
Enter
Type "  { head -c 24 pcap/sigalg-grease.pcap; for f in pcap/sigalg-grease.pcap pcap/macos_tcp_flags.pcap pcap/tls12.pcap pcap/tls-alpn-h2.pcap pcap/ua-os-consistent-linux-syn-linux-ua.pcap pcap/http-simple-get.pcap; do tail -c +25 $f | split -b 512 --filter='cat; sleep 0.05'; sleep 0.9; done; sleep 60; } | cli -l demo.log pcap -f /dev/stdin"
Enter
Type "}"
Enter
Type "curl -s -o /dev/null http://example.com/ &"
Enter
Sleep 300ms
Type "clear"
Enter
Show

Set TypingSpeed 18ms
Type "sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log live -i eth0"
Enter

# Cut while events are still printing.
Sleep 11s
