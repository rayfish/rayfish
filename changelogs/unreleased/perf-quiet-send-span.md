### Performance

- Less CPU per packet: the daemon no longer records a log span for every UDP packet it sends. On a 2-vCPU server this raised throughput by about 11% and cut CPU per Gbit/s by about 13%.
