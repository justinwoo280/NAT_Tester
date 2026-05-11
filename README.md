# NAT_Tester

A small UDP NAT behavior probe based on RFC 3489 (classic four types) and
RFC 4787 / RFC 5780 (modern Mapping / Filtering / Hairpinning behavior).

> Stage 1: Go core library + `natprobe` CLI.
> Stage 2 (separate repo): Android app via `gomobile bind`.

## Features

- Classic NAT type detection (RFC 3489): `OpenInternet`, `UDPBlocked`,
  `FullCone`, `RestrictedCone`, `PortRestrictedCone`, `Symmetric`.
- Behavior detection (RFC 4787 / 5780):
  - Mapping Behavior: `EIM` / `ADM` / `APDM`
  - Filtering Behavior: `EIF` / `ADF` / `APDF`
  - Hairpinning support
- Structured per-packet send/receive event log (human or JSON).
- Optional AI analysis via any OpenAI-compatible API (`chat/completions`
  or `responses`), with strict JSON Schema output.
- Configurable STUN server pool (auto-detects `OTHER-ADDRESS` support).

## Quick start

```bash
go build -o bin/natprobe ./cmd/natprobe
./bin/natprobe probe                   # human-readable
./bin/natprobe probe --json            # machine-readable JSON report
./bin/natprobe probe --ai              # also run AI analysis (requires config)
```

## Configuration

Resolution order:

1. `--config <path>`
2. `./configs/default.yaml`
3. `~/.config/nat_tester/config.yaml`

See [`configs/default.yaml`](configs/default.yaml) and
[`configs/stun-servers.yaml`](configs/stun-servers.yaml).

## License

Apache-2.0 © 2026 justinwoo280
