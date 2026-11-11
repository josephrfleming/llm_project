# Time semantics review

All 12,310 records retain the original ts numeric spelling, source file/physical line and byte locator. The index does not sort/rewrite source bytes or modify timestamps to make files monotonic. Stable ID order for pagination is retrieval order, not event order. Historical replay sorting by timestamp/family/line remains its original separate evaluation order.

| Family | Observed ts span (seconds) | Adjacent within-file reversals | Source timestamp meaning |
|---|---:|---:|---|
| conn | 3197.982102 | 255 | first packet |
| dhcp | 0.000000 | 0 | unmapped |
| dns | 3210.985432 | 145 | earliest DNS protocol message for the entry |
| files | 2999.975227 | 0 | file first seen |
| http | 2999.984637 | 3 | request time |
| ntp | 2048.331522 | 0 | unmapped |
| packet_filter | 0.000000 | 0 | unmapped |
| quic | 3135.301218 | 38 | first QUIC packet for this entry |
| reporter | 0.000000 | 0 | unmapped |
| ssl | 3143.830394 | 95 | SSL connection first detected |
| weird | 2878.635103 | 0 | unmapped |
| x509 | 749.705593 | 0 | current timestamp at certificate logging |

The mixed timestamp span is **3213.132791 seconds**, matching the rounded Phase 11B observation. It mixes family-specific timestamp meanings and is not precise collection duration. The directory suffix `20min` is a historical label; actual collection duration remains NOT_VERIFIED. No clock malfunction is inferred from reversals: transaction/log finalization and source timestamp choices can differ from write order. No cross-sensor offset, ownership or causation was invented.

The numeric timestamp field is distinct from source intervals such as conn.duration or files.duration and from certificate validity or NTP time fields retained as opaque source evidence. Conn duration excludes some trailing nonproductive packets under Zeek's documented semantics; files duration measures analysis. Neither supplies the collection clock. All timestamp values stay private; this report publishes only observed spans and counts.
