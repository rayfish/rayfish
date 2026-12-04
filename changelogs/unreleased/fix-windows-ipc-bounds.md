### Security

- Windows: the service now limits how many local connections and `ray logs` streams it serves at once, and gives up on a client that stops reading its reply, as it already did on Linux and macOS. A local user could otherwise tie up the service with connections it never finished.
