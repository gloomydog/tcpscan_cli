# tcpscan_cli: simple TCP port scanner 

A simple multithreaded TCP port scanner written in C.

## Features

- TCP connect scan (completes the 3-way handshake to determine port state)
- Non-blocking sockets with `select()`-based timeouts
- Parallel scanning via pthreads
- IPv4 and IPv6 support
- Flexible port specs: ranges (`1-1024`), lists (`22,80,443`), or mixed (`1-100,443`)
- CLI options via `getopt`
- Output sorted by port number

## Build

```bash
gcc -o scanner scanner.c -lpthread
```

No dependencies beyond pthreads (POSIX threads).

## Usage

```bash
./scanner [-p ports] [-t timeout_ms] [-j threads] <target_ip>
```

| Option | Description | Default |
|---|---|---|
| `-p` | Port spec (e.g. `1-1024`, `22,80,443`, `1-100,443`) | `1-1024` |
| `-t` | Timeout in ms | `500` |
| `-j` | Number of parallel threads | `100` |

### Example

```bash
./scanner -p 1-1024 -t 300 -j 200 xxx.xxx.x.x
```

```
Starting scan on xxx.xxx.x.x (1024 ports, 200 threads, 300ms timeout)

PORT     PROTOCOL   STATE
22       tcp        open
55       tcp        open
433      tcp        filtered
```

## How it works

1. Ports are parsed and sorted into a single array; a shared cursor (protected by a mutex) hands out one port at a time to whichever worker thread asks next.
2. Each thread connects non-blocking and uses `select()` with a timeout to detect the outcome.
3. Success (`SO_ERROR == 0`) = `open`, immediate refusal = `closed` (not printed), timeout = `filtered`.
4. Results are stored in an array indexed the same way as the sorted port list, then printed after all threads finish — so output is always in port-number order regardless of thread completion order.

## Known limitations

- TCP connect scan only (no SYN/half-open scan, no UDP).
- No service/banner detection.
- Requires no root privileges (no raw sockets), but this also rules out SYN scanning.

## License

MIT
