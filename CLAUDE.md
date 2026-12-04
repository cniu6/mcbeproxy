# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

MCPE Server Proxy - A high-performance UDP proxy for Minecraft Bedrock Edition game servers. Routes MCPE traffic through upstream proxy nodes (Shadowsocks, VMess, Hysteria2) with load balancing, player tracking, and access control.

## Build Commands

```bash
# Full build (frontend + Go binary for Windows/Linux)
build.bat

# Manual Go build (requires frontend built first)
go build -tags=with_utls -ldflags="-s -w" -o mcpeserverproxy.exe .

# Build frontend only
cd web && npm install && npm run build

# Run tests
go test ./...

# Run tests for specific package
go test ./internal/proxy/...
go test ./internal/config/...
```

## Running

```bash
# Default (uses config.json, server_list.json)
./mcpeserverproxy.exe

# Custom config
./mcpeserverproxy.exe -config myconfig.json -servers myservers.json

# Debug mode
./mcpeserverproxy.exe -debug
```

## Architecture

### Entry Point
`main.go` - Initializes all components: config loading, database, proxy server, ACL manager, API server.

### Core Packages (`internal/`)

| Package | Purpose |
|---------|---------|
| `proxy/` | Core proxy logic - listeners, forwarders, outbound management, load balancing |
| `config/` | Configuration management with hot reload (file watching) |
| `api/` | REST API (Gin) + embedded Vue.js dashboard |
| `session/` | Player session tracking with garbage collection |
| `db/` | SQLite persistence (players, sessions, ACL, API keys) |
| `acl/` | Blacklist/whitelist access control |
| `protocol/` | RakNet/MCBE protocol handling, login packet parsing |
| `auth/` | Xbox Live authentication |
| `monitor/` | Prometheus metrics, system stats, goroutine tracking |
| `logger/` | Structured logging with file rotation |

### Proxy Modes
- `passthrough` - Forwards raw RakNet bytes, extracts player info from login packets
- `raknet` - Full RakNet protocol proxy
- `mitm` - Man-in-the-middle with gophertunnel (full protocol access)
- `raw_udp` - Raw UDP forwarding
- `transparent` - Transparent proxy mode
- `nethernet` - Terminates NetherNet (WebRTC) on both sides via gophertunnel; sees player data, highest cost

### Automatic NetherNet relay
`auto` (`proxy_mode: "auto"`) and plain `udp` provide NetherNet signaling on the TCP twin of their UDP port; `raw_udp` is RakNet only and must be switched to `auto` explicitly. NetherNet is preferred: while the target answers the capability probe, `GET /v1/join` returns its metadata and offers are bridged. After 3 setup failures within 10 minutes (offer transport error, upstream 5xx or non-SDP answer, bridge error, or a session that never delivered downstream media), NetherNet is degraded for 1, 2, 4, then 5 minutes: `GET /v1/join` and offers answer 503 so clients fall back to RakNet; the first downstream media after the cooldown clears the counters. A probe that fails after the target was reachable keeps the last good result for 2 minutes and re-probes every 10 seconds. `internal/proxy/nethernet_relay.go` forwards the original SDP offer and target capability metadata, rewrites only answer ICE candidates, and relays encrypted media on the shared UDP listener (STUN ufrag demux). No game-version conversion or DTLS termination; player names are not visible. Unsupported or not-yet-probed targets return 503; RakNet fallback depends on client and target support. Open both TCP and UDP on the same port; a TCP bind conflict leaves legacy UDP running. Public NAT mapping and an independently hosted signaling URL remain optional overrides. Access control is enforced at offer time for `auto` mode using the verified signaling identity — the same blacklist/whitelist rules as the RakNet login path — and a denial answers 503 like an unhealthy relay without affecting health or upstream contact; a whitelist requires a verified identity, blacklist-only cannot judge unverified identities and lets them through, established NetherNet sessions are not kicked when a list changes because media is encrypted, and plain `udp` has no ACL.

A client reaches the relay over several ICE pairs at once (Wi-Fi + cellular, a VPN adapter, TURN), each from its own source address, and libwebrtc keeps the unused ones alive with a check every 25s. `nethernet_relay_paths.go` treats every address that passes an authenticated check as a path of the session: datagrams from any path go upstream, a check's response goes back to the path that sent it, and the rest of the downstream follows the client's media. An authenticated check alone must not move the downstream while the current path is alive - doing so dropped the selected pair's media for ~2s on every backup check. `session closed` logs `paths` / `path_switches` / `backup_checks`.

### Hot path
Never block a shared receive loop: kick sends run via `sendKickAsync`, session DB writes via `sessionPersister` (bounded queue + capped overflow, never blocks or writes inline), and the transparent listener shards workers per client to keep packet order. `raw_udp`/`plain_udp` receive loops are allocation-free in steady state (`udpAddrCache`, `readPacketConn`/`writePacketConn` fast paths for dialed sockets). TCP signaling/health-check/API-test dials reuse pooled per-config dialers (`internal/proxy/tcp_dialer_pool.go`; idle TTL 5 min, cap 256, config/hop edits retire dependents) instead of a full proxy handshake per connection. `OutboundManager.Reload` only recreates nodes whose cached outbound was retired by a config change — never-used nodes stay lazy and are built on first use through the shared `singboxInitGroup` singleflight (bounded worker pool `min(16, 2*GOMAXPROCS)`). Guard with `go test ./internal/proxy -run '^$' -bench RoundTrip -benchmem` (0 allocs/op expected).

### Stall capture log
Each link-stall event produces exactly two console WARN records: a one-line trigger (`UDP link stall: ... (collecting 5s)`) at detection and one aligned multi-section report at window end (route / trigger / timeline / hops / nodes / note). The `nodes` section lists route hops plus the server's load-balance candidates with per-window latency stats; `!` marks anomalies. Structured `UDP stall_capture` JSON stays in the log file only via `logger.DiagnosticFileOnly`; rendering and node lookups run on a bounded worker (16 jobs, 50 ms node budget) so the sampling goroutine never blocks.

### Paced downstream (`downstream_limit_kbps`)
For servers behind a policed egress (cloud bandwidth cap) whose RakNet sender has no congestion control. `raknet` mode paces inside the vendored go-raknet (`SetSendRate`, see third_party/go-raknet/PATCHED.md). `raw_udp` uses `proxy/raw_udp_pacer.go`: the proxy ACKs/NACKs the server's datagrams itself, queues the frames byte for byte, sends them at the rate under its own datagram numbers, consumes the client's ACK/NACKs, and resends lost reliable frames under new numbers. While a pacer is active, `sendDatagramSeq` mirrors the pacer's numbering (injected kicks use `takeSeq`). A client silent for 10s is treated as gone: no more ACKs to the server, so the server times the player out.

### Network routing (`internal/netroute`, `network.json`)
Global outgoing interface + Proxifier-style destination rules (IP / CIDR / `a.b.c.*` / ranges / domains / `*.domain` / globs, per-target ports, port lists; actions default/direct/proxy/block, optional per-rule interface). Compiled once, published via an atomic pointer; with nothing configured every helper is the plain `net` call. Every outgoing socket must go through it: use `netroute.Dialer/BindDialer/DialContext/DialUDP/ListenUDP` instead of `net.Dialer{}` / `net.DialUDP` / `net.ListenUDP("udp", nil)`. sing-box nodes are covered by `directDialer`; xray and mihomo are hooked in `proxy/netroute_hooks.go`. Pinning uses `IP_UNICAST_IF` (Windows) / `SO_BINDTODEVICE` (Linux, source-address fallback); loopback is never pinned. Local interceptors that redirect to 127.0.0.1 (Proxifier, TUN) break pinned TCP. Rule actions apply to proxy-port traffic; the interface part applies to all outgoing sockets. API: `/api/network`, `/api/network/interfaces` (adaptive-TTL cache, `?refresh=1`), `/api/network/test`.

### Multi-user proxy ports (`users` in `proxy_ports.json`)
One listening port, many credentials, each with its own route (node / `@group` / `a,b` / `direct`, empty = port route), IP whitelist, max connections, expiry, UDP toggle and rule opt-out (`proxy/proxy_port_users.go`). The credential table is swapped atomically on edits (no listener restart, live connections keep their identity); per-user counters live in the manager's registry and survive restarts. SOCKS4 carries `user:pass` in USERID.

### Access control
`raw_udp` RakNet logins fail closed under whitelist when a fresh connection's Login packet never parses (first OCR seen but no successful parse within ~10 s): the client is disconnected with a whitelist reason. Blacklist-only settings cannot judge unverified identities, so they stay fail-open with a rate-limited warning. `auto`/NetherNet offers are gated at offer time by the verified signaling identity (see Automatic NetherNet relay); `plain udp` relay has no ACL.

### Key Data Flow
1. Minecraft clients connect via RakNet UDP
2. Proxy extracts player info from login packets
3. Traffic routed through upstream proxy nodes (sing-box dialer factory)
4. Load balancer selects nodes (least-latency, round-robin, random, least-connections)
5. Sessions tracked in memory + persisted to SQLite

### Configuration Files
- `config.json` - Global settings (api_port accepts a port number for all interfaces or a `"host:port"` string, database path, logging)
- `server_list.json` - MCPE server configurations (targets, ports, proxy modes; `udp_speeder.binary_path` basename must match the `speederv2[variant][.exe]` family, `extra_args` ≤32 entries ×256 B, `key`/`fec` ≤256 B, no control chars). An entry that fails validation does not stop the process: it is loaded disabled (reason in the ERROR log and `config_error` in the server API, never started), a reload keeps that server's previous valid config, and a missing or duplicate `id` still fails the load. `nethernet_identity_file` and `xbox_token_path` must stay inside the program directory (relative without `..`, or absolute under the working directory), and the Xbox token cache refuses to overwrite or delete a file that is not a token cache
- `proxy_outbounds.json` - Upstream proxy nodes (SS, VMess, Hysteria2)

All config managers write through `atomicWriteFile`/`writeFileAtomically` with mode `0600` (POSIX owner-only; Windows uses `MoveFileEx` for atomic replace). API authentication reads an in-memory snapshot of the `api_keys` table (`internal/api/api_key_cache.go`, 30 s TTL, immediate reload when keys are created or deleted) instead of a DB hit per request, and the access log is enqueued to a bounded async writer flushed on shutdown.

### Frontend
`web/` - Vue 3 + Vite + Naive UI dashboard, built output goes to `internal/api/dist/` and is embedded in the Go binary.

### Key Dependencies
- `github.com/sandertv/gophertunnel` - MCBE protocol
- `github.com/sandertv/go-raknet` - RakNet UDP protocol
- `github.com/gin-gonic/gin` - HTTP API
- `github.com/apernet/hysteria` - Hysteria2 proxy
- `github.com/sagernet/sing-*` - sing-box proxy protocols
- `modernc.org/sqlite` - Pure Go SQLite
