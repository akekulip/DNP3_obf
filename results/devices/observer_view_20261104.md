| Feature | 192.168.10.7 | 192.168.10.8 | Differs |
|---|---|---|---|
| mixed.native.wire_octets | `91` | `91` | no |
| mixed.native.frames | `[91]` | `[91]` | no |
| mixed.native.objects | `[[1, 2, 0, 0, 15], [30, 1, 0, 0, 7]]` | `[[1, 2, 0, 0, 15], [30, 1, 0, 0, 7]]` | no |
| mixed.padded.wire_octets | `293` | `293` | no |
| mixed.padded.frames | `[202, 91]` | `[202, 91]` | no |
| mixed.padded.objects | `[[1, 2, 1, 1024, 1185], [1, 2, 0, 0, 15], [30, 1, 0, 0, 7]]` | `[[1, 2, 1, 1024, 1185], [1, 2, 0, 0, 15], [30, 1, 0, 0, 7]]` | no |
| integrity.native.wire_octets | `134` | `140` | yes |
| integrity.native.frames | `[134]` | `[140]` | yes |
| integrity.native.objects | `[[1, 2, 0, 0, 15], [10, 2, 0, 0, 31], [30, 4, 0, 0, 20]]` | `[[1, 2, 0, 0, 15], [10, 2, 0, 0, 31], [30, 4, 0, 0, 22]]` | yes |
| integrity.padded.wire_octets | `294` | `294` | no |
| integrity.padded.frames | `[160, 134]` | `[154, 140]` | yes |
| integrity.padded.objects | `[[30, 4, 1, 1024, 1085], [1, 2, 0, 0, 15], [10, 2, 0, 0, 31], [30, 4, 0, 0, 20]]` | `[[30, 4, 1, 1024, 1083], [1, 2, 0, 0, 15], [10, 2, 0, 0, 31], [30, 4, 0, 0, 22]]` | yes |
| tcp.syn_ack_options | `[["mss", 1460], ["nop"], ["wscale", 0], ["nop"], ["nop"], ["sack_ok"], ["nop"], ["nop"], "ts"]` | `[["mss", 1460], ["nop"], ["wscale", 0], ["nop"], ["nop"], ["sack_ok"], ["nop"], ["nop"], "ts"]` | no |
| tcp.window | `8688` | `8688` | no |
| tcp.ttl | `64` | `64` | no |
| tcp.data_headers | `["52"]` | `["52"]` | no |
| tcp.df | `"clear"` | `"set"` | yes |
| tcp.tsval_at_syn_ack | `2266656360` | `19814160` | yes |
