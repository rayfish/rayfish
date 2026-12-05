### Performance

- Lower latency under load: when a transfer fills a slow link, Rayfish now notices the queue building and backs off instead of filling it. On a 100 Mbit/s link with 40 ms round trip, ping during a download dropped from about 200 ms to about 50 ms at nearly the same speed.
- Traffic that does not slow down, such as a UDP flood, no longer fills the send queue for everything else. With a 150 Mbit/s flood on a 100 Mbit/s link, ping lost about 4% instead of 40% and waited about 140 ms instead of 820 ms.
