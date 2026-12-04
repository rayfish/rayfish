### Performance

- Lower latency under load: when a transfer fills a slow link, Rayfish now notices the queue building and backs off instead of filling it. On a 100 Mbit/s link with 40 ms round trip, ping during a download dropped from about 200 ms to about 50 ms at nearly the same speed.
