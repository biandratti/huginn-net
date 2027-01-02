# A real live capture with 4 workers, in a private network: no root, and no traffic of this computer.
# Hidden, `demo-traffic.sh` sends the packets of some files of pcap/ to eth0.
# Without tcp-uptime: the packets are sent slowly, so the uptimes would be wrong.
# The kernel chooses the worker of each connection, and changes it at each boot: if one has no packets, use
# other files.
# Linux only, with socat. Record from the repo root:
#   cargo build --release --example cli -p huginn-net --features db,tcp-syn,tcp-syn-ack,tcp-mtu,http-p0f-request,http-p0f-response,http-akamai,tls-stable-v1
#   vhs scripts/demo.tape

Output scripts/demo.gif

Set Shell "bash"
Set FontFamily "DejaVu Sans Mono"
Set FontSize 16
Set Width 1760
Set Height 860
Set Padding 32
Set Margin 16
Set MarginFill "#11111b"
Set BorderRadius 14
Set WindowBar Colorful
Set WindowBarSize 38
Set Theme "Catppuccin Mocha"
Set LineHeight 1.15
Set TypingSpeed 4ms
Set Framerate 12

Hide
Type "unshare --user --map-root-user --net bash --norc"
Enter
Sleep 300ms
Type "export PS1='huginn $ '; set +m"
Enter
Type "ip link add eth0 mtu 9000 type veth peer name eth1 mtu 9000 && ip link set eth0 up && ip link set eth1 up"
Enter
Type "sudo() { (sleep 0.8; cd pcap; exec ../scripts/demo-traffic.sh eth1 tls-split-client-hello.pcap http2-chrome-157.pcap fp_tcp_linux_ubuntu24.pcap http-simple-get.pcap sigalg-grease.pcap http2-firefox-159.pcap mysql-tls.pcap http2-curl-8.5.pcap) & $@; }"
Enter
Sleep 500ms
Type "clear"
Enter
Show

Set TypingSpeed 18ms
Type "sudo ./target/release/examples/cli -l demo.log live parallel -w 4 -i eth0"
Enter

Sleep 12s
