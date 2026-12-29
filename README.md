![msrpc, part of The Manticore Project](./.github/banner.png)

<p align="center">
      Enumerate, monitor, and fuzz MS-RPC interfaces through a target's endpoint mapper.
      <br>
      <a href="https://github.com/TheManticoreProject/msrpc/actions/workflows/commit.yaml" title="Build on commit"><img alt="Build on commit" src="https://github.com/TheManticoreProject/msrpc/actions/workflows/commit.yaml/badge.svg"></a>
      <img alt="GitHub release (latest by date)" src="https://img.shields.io/github/v/release/TheManticoreProject/msrpc">
      <img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/TheManticoreProject/msrpc">
      <br>
</p>

`msrpc` consolidates MS-RPC / DCE-RPC reconnaissance behind a single protocol-noun
binary with verb subcommands over a shared connection/auth core.

## Features

- [x] `dump` - enumerate **all** RPC endpoints registered with a target's endpoint
      mapper (EPM), grouped by interface.
- [x] `monitor` - watch the endpoint mapper on a refresh loop and report endpoints as
      they are created and deleted, with timestamps.
- [x] `cli` - interactive console to `bind` an interface and `fuzz` its opnums or its
      interface version range, resolving endpoints automatically via the endpoint mapper.
- [x] Two transports to reach the endpoint mapper: `ncacn_ip_tcp` (TCP/135, usually
      unauthenticated) and `ncacn_np` (`\pipe\epmapper` over SMB/445, authenticated).
- [x] Resolves well-known interface UUIDs to service names (e.g. MS-SAMR, MS-SCMR,
      MS-SRVS) using the framework's interface catalog.
- [x] Human-readable tree output and a machine-readable `--json` mode.

## Installation

Build from source with Go 1.25 or newer.

```sh
git clone https://github.com/TheManticoreProject/msrpc.git
cd msrpc
go build -o manticore-msrpc .
```

On Windows, use `go build -o manticore-msrpc.exe .`. When a release is published,
its [assets](https://github.com/TheManticoreProject/msrpc/releases) include binaries
named `manticore-msrpc-<os>-<arch>` with an `.exe` extension on Windows.

## Usage

The first positional argument selects the mode. Use `--help` to list the available modes.

```text
$ ./manticore-msrpc --help
manticore-msrpc - by Remi GASCOU (Podalirius) @ TheManticoreProject - v1.0.0

Usage: manticore-msrpc <cli|dump|monitor>

   cli      Open an interactive console to bind and fuzz RPC interfaces on the target.
   dump     Enumerate all RPC endpoints registered with the target's endpoint mapper.
   monitor  Watch the endpoint mapper on a refresh loop and report created/deleted RPC endpoints.
```

### `dump`

Enumerate every endpoint the target's endpoint mapper has registered. Over the default
TCP transport the endpoint mapper is typically reachable unauthenticated:

```
$ ./manticore-msrpc dump --host 10.0.0.5
```

The SMB named-pipe transport requires an authenticated session to `IPC$`.
For password authentication, set `MSRPC_PASSWORD` before running these examples.

```
$ ./manticore-msrpc dump --host 10.0.0.5 --transport smb -d MANTICORE -u jdoe -p "$MSRPC_PASSWORD"
$ ./manticore-msrpc dump --host 10.0.0.5 --transport smb -d MANTICORE -u jdoe -H :a1b2c3...
```

Use `--filter` to narrow the results by interface or service. Use `--json` to write the result array to stdout.

```
$ ./manticore-msrpc dump --host 10.0.0.5 --filter spoolss
$ ./manticore-msrpc dump --host 10.0.0.5 --json
```

```text
$ ./manticore-msrpc dump --help
Usage: manticore-msrpc dump [--domain <string>] [--username <string>] [--password <string>] [--hashes <string>] --host <string> [--transport <string>] [--port <tcp port>] [--filter <string>] [--json] [--debug]


  Authentication:
    -d, --domain <string>   Active Directory domain to authenticate to (smb transport). (default: "")
    -u, --username <string> User to authenticate as (smb transport). (default: "")
    -p, --password <string> Password to authenticate with (smb transport). (default: "")
    -H, --hashes <string>   NT/LM hashes, format is LMhash:NThash (smb transport). (default: "")

  Connection Settings:
    --host <string>          Hostname or IP address of the target machine.
    -t, --transport <string> Transport to reach the endpoint mapper: 'tcp' (ncacn_ip_tcp) or 'smb' (ncacn_np). (default: "tcp")
    --port <tcp port>        Endpoint mapper port (default: 135 for tcp, 445 for smb). (default: 0)

  Dump options:
    -f, --filter <string> Keep only interfaces whose UUID, name, protocol or binding matches this case-insensitive substring. (default: "")

  Output:
    --json          Emit JSON instead of the tree view. (default: false)
    --debug         Enable debug mode. (default: false)
```

### `monitor`

Watch the endpoint mapper on a refresh loop and report endpoints as they appear and
disappear. The current registrations form the baseline (they are not printed); from then
on, only changes are shown - a yellow timestamp followed by `Endpoint was created` (green)
or `Endpoint was deleted` (red). Steady-state endpoints stay silent. Press `Ctrl-C` to
stop.

```
$ ./manticore-msrpc monitor --host 10.0.0.5
$ ./manticore-msrpc monitor --host 10.0.0.5 --interval 5 --filter spoolss
$ ./manticore-msrpc monitor --host 10.0.0.5 --transport smb -d MANTICORE -u jdoe -p "$MSRPC_PASSWORD"
```

```
[>] Monitoring RPC endpoints on 10.0.0.5 every 1s (baseline: 514 endpoints). Press Ctrl-C to stop.
[2026-06-16 19h22m51s] Endpoint was created: spoolss 12345678-1234-abcd-ef00-0123456789ab v1.0: ncacn_ip_tcp:10.0.0.5[49680] (MS-RPRN - Print System Remote Protocol)
[2026-06-16 19h23m07s] Endpoint was deleted: spoolss 12345678-1234-abcd-ef00-0123456789ab v1.0: ncacn_ip_tcp:10.0.0.5[49680] (MS-RPRN - Print System Remote Protocol)
```

```text
$ ./manticore-msrpc monitor --help
Usage: manticore-msrpc monitor [--domain <string>] [--username <string>] [--password <string>] [--hashes <string>] --host <string> [--transport <string>] [--port <tcp port>] [--interval <int>] [--filter <string>] [--debug]


  Authentication:
    -d, --domain <string>   Active Directory domain to authenticate to (smb transport). (default: "")
    -u, --username <string> User to authenticate as (smb transport). (default: "")
    -p, --password <string> Password to authenticate with (smb transport). (default: "")
    -H, --hashes <string>   NT/LM hashes, format is LMhash:NThash (smb transport). (default: "")

  Connection Settings:
    --host <string>          Hostname or IP address of the target machine.
    -t, --transport <string> Transport to reach the endpoint mapper: 'tcp' (ncacn_ip_tcp) or 'smb' (ncacn_np). (default: "tcp")
    --port <tcp port>        Endpoint mapper port (default: 135 for tcp, 445 for smb). (default: 0)

  Monitor options:
    -i, --interval <int>  Seconds between endpoint-map snapshots. (default: 1)
    -f, --filter <string> Keep only interfaces whose UUID, name, protocol or binding matches this case-insensitive substring. (default: "")

  Output:
    --debug         Enable debug mode. (default: false)
```

### `cli`

Open an interactive console against the target. Endpoints are resolved automatically
through the endpoint mapper, so commands take only an interface UUID and version:

```
$ ./manticore-msrpc cli --host 10.0.0.5
■[msrpc://10.0.0.5]> help
Available commands:
  bind <uuid> <version>                       Bind to an interface and report whether it answers.
  fuzz opnums <uuid> <version>                Enumerate the valid opnums of an interface.
  fuzz version <uuid> [min] [max]             Find which interface versions exist (default 0 to 10, step 0.1).
  info                                        Show the current target.
  help                                        Show this help.
  exit                                        Leave the console.
```

- `bind <uuid> <version>` resolves the interface via `ept_map`, connects to the resolved
  endpoint and performs a DCE/RPC bind, reporting success or failure.
- `fuzz opnums <uuid> <version>` probes each opnum with an empty stub on a fresh binding:
  `nca_s_op_rng_error` marks the end of the opnum range, any other fault (or a response)
  means the opnum exists.
- `fuzz version <uuid> [min] [max]` walks the version range (default `0` to `10` in steps
  of `0.1`) and reports which versions exist.

> Note: opnum probing is most precise against an authenticated session. Over an
> unauthenticated bind, interfaces that require authentication answer every call with
> `nca_s_fault_access_denied` (which masks the opnum-range signal)

#### Console options

```text
$ ./manticore-msrpc cli --help
Usage: manticore-msrpc cli [--domain <string>] [--username <string>] [--password <string>] [--hashes <string>] --host <string> [--transport <string>] [--port <tcp port>] [--debug]


  Authentication:
    -d, --domain <string>   Active Directory domain to authenticate to (smb transport). (default: "")
    -u, --username <string> User to authenticate as (smb transport). (default: "")
    -p, --password <string> Password to authenticate with (smb transport). (default: "")
    -H, --hashes <string>   NT/LM hashes, format is LMhash:NThash (smb transport). (default: "")

  Connection Settings:
    --host <string>          Hostname or IP address of the target machine.
    -t, --transport <string> Transport to reach the endpoint mapper: 'tcp' (ncacn_ip_tcp) or 'smb' (ncacn_np). (default: "tcp")
    --port <tcp port>        Endpoint mapper port (default: 135 for tcp, 445 for smb). (default: 0)

  Output:
    --debug         Enable debug mode. (default: false)
```

## Demonstration

This run queries a loopback endpoint mapper fixture for the Server Service (`srvsvc`).

```text
$ ./manticore-msrpc dump --host 127.0.0.1 --port 44167 --filter srvsvc
manticore-msrpc - by Remi GASCOU (Podalirius) @ TheManticoreProject - v1.0.0

[2026-12-29 22h20m54s.429842] [>] Enumerating RPC endpoints on 127.0.0.1
[2026-12-29 22h20m54s.429891] [>] Registered interfaces (1):
[2026-12-29 22h20m54s.429894]   └── srvsvc 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0 (MS-SRVS - Server Service)
[2026-12-29 22h20m54s.429897]       └── ncacn_ip_tcp:127.0.0.1[49152] 'Local fixture'
[2026-12-29 22h20m54s.429898]
[2026-12-29 22h20m54s.429900] [>] Found 1 endpoints across 1 interfaces.
[2026-12-29 22h20m54s.429904] Done.
```

## Contributing

Pull requests are welcome. Feel free to open an issue if you want to add other features.

## Credits

- [Podalirius](https://github.com/p0dalirius) for the original idea and implementation.
