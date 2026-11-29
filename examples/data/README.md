### PCAP Data
A good resource for PCAP data is : [https://wiki.wireshark.org/SampleCaptures]()

- #### http.pcap:
A simple HTTP request and response
 
- #### nb6-http.pcap:
provided by french ISP SFR, there are three different HTTP requests: first was sent on the private IPv4 network (IPoE), second was sent on the public IPv4 network, third was sent on the public IPv6 network (L2TP tunnel).

### Snoop Data

- #### snoop_preview_clip.snoop:
Three whole frames (`incl_len == orig_len`). The middle 60-octet frame is longer than the 32-octet preview window, so its last 28 octets are hidden in the preview yet remain stored on disk. Used by `examples/snoop_preview_audit.py` and the snoop fixture regression tests.

- #### snoop_capture_gap.snoop:
Four frames covering the three evidence kinds: a frame truncated at capture time (80 octets on the wire, 40 stored), an interval where the cumulative drops counter rises by 3 (three frames never recorded), silent time gaps with no drop evidence (unobserved), and a whole long frame whose tail the preview clips. The dropped and unobserved spans cannot be turned into frames.

