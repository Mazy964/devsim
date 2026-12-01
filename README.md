# devsim

**devsim** is a DHCP + Modbus TCP **slave (device) simulator** for lab test benches: you point it at a NIC,
it brings up `N` virtual devices that speak real DHCP (DORA / INIT-REBOOT) and serve Modbus TCP on port 502,
answers ARP for every lease it hands out, and exposes an HTTP control/observation API.

It was built to drive a gateway/PLC under test — the box under test is the **DHCP server + Modbus TCP master**,
devsim is the **field of devices** behind it.

- **Rust engine (`rust/`) — primary implementation.** One process, one pcap TX/RX thread, `smoltcp` per device.
  Tested up to **1024 devices**; 252 devices is a typical bench load.
- **Python implementation (`source/`) — kept as a historical record.** It is the original GUI/headless simulator
  this Rust engine replaces. It still builds and runs, but it is not the supported path any more.

> This repository is the cleaned-up continuation of an internal simulator originally named `CM941Sim`
> (CM941 gateway test bench). It is now published as **devsim**. Python sources still mention the original
> project paths and product names — they are kept verbatim as reference material.

## What it does

| Capability | Notes |
|---|---|
| DHCP server + client emulation | per-device DORA, INIT-REBOOT, RELEASE; leases persisted in `runstate/rust_leases.json` |
| Modbus TCP slaves on :502 | one `smoltcp` stack per device (FC3/6/16, register bank in memory) |
| ARP responder | answers for **every** IP it has ever leased (including grace/expired leases) |
| Scale + pacing | `--devices N`, `--rate 台/s` admission pacing (20/s default, 150/s for the 1024-device profile) |
| Dual-gateway / dual-ACK | two DHCP servers may ACK the same device; each lease set is tracked separately (`--no-dual-lease`, `--dual-delay-ms`) |
| MAC override | `--mac-override <id|DeviceNNNN>:<MAC>` for board-swap / same-name-takeover tests |
| HTTP API | `GET /status`, `POST /rpc` (device start/stop, memory read/write, shutdown) |
| Observability | `runstate/heartbeat.log` (200 ms heartbeat, `STALLED` marker), one-shot `ALL READY … elapsed=Ns` line |
| pcap capture | optional receive-side capture with BPF filtering / sharding |

## Quick start (Rust engine)

Requirements: Windows 10/11 + Rust toolchain; for native (real-NIC) mode you also need **Npcap** (WinPcap-compatible
mode) and the Npcap SDK for linking. Pure `sim` mode needs no packet driver at all.

> **Runtime DLLs (native mode):** `devsim.exe` loads `wpcap.dll` + `Packet.dll` **from its own directory**;
> if they are missing the process exits with `0xC0000135` (STATUS_DLL_NOT_FOUND). They are build/runtime
> artifacts and are **not** committed — run `powershell -File rust\scripts\fetch_npcap_dlls.ps1` once
> (it copies them out of `C:\Windows\System32\Npcap`).

~~~bash
# build the engine (native = real NIC via pcap; omit --features native for the loopback sim mode)
cargo build -p devsim-engine --features native --release

# 1) offline/self-test mode: fake DHCP server, in-memory loop, no NIC
target/release/devsim serve

# 2) real-NIC mode: 252 devices on the given adapter
target/release/devsim serve --native --nic "Intel(R) Ethernet Controller I226-LM" \
    --mac 58-47-CA-7D-43-68 --devices 252 --rate 150
~~~

Then poll readiness (see below) and only afterwards power on / reset the device under test.

### Readiness

~~~bash
curl -s http://127.0.0.1:8788/status
# {"running":false,"device_count":252,"devices":[{"device_id":1,"status":"running"}, …]}
~~~

Device status is one of `stopped` / `provisioning` / `running`; a device flips to `running` when it got its lease.
So: **ready = every device is `running`**.

⚠ Do **not** use the top-level `running` field as a readiness flag — it only reflects an explicit
`devices.start_all` bookkeeping flag and stays `false` in native serve mode while all devices are up.

## HTTP API

| Method | Endpoint | Body / params | Purpose |
|---|---|---|---|
| GET | `/status` | — | `{running, device_count, devices:[{device_id,status,ip}], bound_count, ready, elapsed_s}` |
| POST | `/rpc` | `{"method":"devices.start","params":{"device_id":5}}` | start one device |
| POST | `/rpc` | `{"method":"devices.stop","params":{"device_id":5}}` | stop one device |
| POST | `/rpc` | `{"method":"devices.start_all"}` / `{"method":"devices.stop_all"}` | bulk start/stop (**stop_all only stops devices**) |
| POST | `/rpc` | `{"method":"system.shutdown"}` | graceful process exit (RELEASE + flush pcap) |
| POST | `/rpc` | `{"method":"memory.read","params":{"device_id":5,"start":0,"count":4}}` | read holding registers |
| POST | `/rpc` | `{"method":"memory.write","params":{"device_id":5,"start":0,"values":[1,2]}}` | write holding registers |
| POST | `/rpc` | `{"method":"devices.freeze","params":{"device_id":5}}` | **t40/G3** freeze one device (stops answering; sim only) |
| POST | `/rpc` | `{"method":"devices.unfreeze","params":{"device_id":5}}` | **t40/G3** unfreeze |
| POST | `/rpc` | `{"method":"devices.mark","params":{"device_id":5}}` | **t40/G4** inject one 0x88B5 marker frame from that device |
| POST | `/rpc` | `{"method":"devices.renew","params":{"device_id":5}}` | **t40/G5** immediate DHCP renew (RFC 2131 REQUEST) |
| POST | `/rpc` | `{"method":"devices.renew_all"}` | **t40/G5** renew every bound device |
| POST | `/rpc` | `{"method":"devices.add","params":{"name":"Device0200","mac":"02:00:9a:41:00:c8","ip":"10.10.10.20"}}` | **t40/G6** add a device at runtime (ip optional) |
| POST | `/rpc` | `{"method":"devices.set_name","params":{"device_id":5,"name":"Device0140"}}` | **t40/G6** rename (DHCP hostname / option-61) |
| POST | `/rpc` | `{"method":"devices.remove","params":{"device_id":5}}` | **t40/G6** remove a device |

### Device control RPCs (t40) — sim vs native

All device-control RPCs are **queued**: the call returns `{"queued":true,...}` and the engine tick thread applies the
command on its next tick (a few ms). `status` then reports `frozen` / `marked` per device, so the effect is
observable without a second channel.

| RPC | sim | native | notes |
|---|---|---|---|
| `devices.freeze` / `devices.unfreeze` | OK | **OK** | frozen device is skipped by admission, inbound routing and all timers — it stops answering but **lease timers keep running** (expiry semantics unchanged). native uses the same tick loop, so it works on the bench too |
| `devices.mark` | OK | explicit error | pushes one broadcast frame, ethertype `0x88B5`, payload `CM941-MARK` + device MAC; `status.marked` counts |
| `devices.renew` / `devices.renew_all` | OK | explicit error | builds a real unicast DHCP REQUEST (`Tx::Renew`); devices without a lease count as skipped |
| `devices.add` / `devices.remove` / `devices.set_name` | OK | explicit error | runtime table editing; native needs an engine restart with a new `--devices-file` |
| `devices.force_renew` | OK (inject queue) | explicit error | **t40 guard**: the old native path reported `injected:true` while nothing consumed the queue (unbounded Vec growth) |

Native rationale (mark/renew/add/remove only): the native loop owns the pcap handle and a fixed device table built at startup; mutating it live
would need a rebuild path that does not exist yet. The RPCs therefore return explicit sim-only errors instead of
silently doing nothing.

> **Status fields (t26 / G1 — additive, backward compatible)**
>
> - `bound_count` = devices that already hold an address (registry status `running`, set by the assembly on bind);
> - `ready` = `device_count > 0` and every device is `running` (this is what bench automation should poll);
> - `elapsed_s` = seconds since `serve` started;
> - `devices[].ip` = the configured address of that device (explicit from the device file, or derived from the subnet).
>   Existing fields (`running` / `device_count` / `devices[].device_id / .status`) are unchanged.
>
> **Device table from file (t26 / G2): `--devices-file <path>`**
>
> Replaces the synthetic `--devices N` table with an explicit list (mutually exclusive with `--devices`):
>
> ```json
> [
>   {"device_id": 1, "name": "Device0000", "mac": "02:00:9a:41:00:00", "ip": "192.168.101.102"},
>   {"device_id": 2, "name": "Device0001", "mac": "02:00:9a:41:00:01"}
> ]
> ```
>
> `device_id` / `name` / `ip` are optional (`device_id` defaults to array index+1, `name` to `Device{idx:04}`,
> `ip` to the subnet-derived address); `mac` is required. A sample lives at `rust/docs/devices.sample.json`.
> Bad JSON / bad MAC / duplicate ids exit with code 2 and a readable message (never a silent fallback).

> **DHCPFORCERENEW (t32 / 035748 — RFC 3203)**
>
> Simulated devices now handle **DHCPFORCERENEW** (DHCP message type 9). On receipt the device
> clears its lease (primary + secondary + cached requested-IP), returns to INIT and re-runs DORA
> with a fresh xid; the option-61 client-id fingerprint is unchanged (it lives in `DhcpConfig`).
>
> Observability:
> - per-device `forcerenew_rx` / `last_forcerenew_unix` in `GET /status` (devices[]) and in the
>   new RPC `{"method":"dhcp.state"}`;
> - bench trigger (sim only, for unit tests — the real 035748 scenario is driven by the gateway):
>   `{"method":"devices.force_renew","params":{"device_id":2}}` injects a FORCERENEW into the
>   engine receive path (same parser/state machine as a real frame).
>
> Note: in sim mode the device IP comes from `--devices-file` / the derived subnet, so the re-DORA
> returns the same address; to reproduce an **IP change** (the 035748 case) point the engine at a
> different address map (edit `docs/devices.sample.json`) or let the real gateway hand out the new pool.

> **Shutdown semantics (S502b — do not conflate the two verbs)**
>
> - `devices.stop_all` stops the **virtual devices only**. The engine keeps running and keeps answering
>   `/status`; the response is `{"stopped":N,"note":"devices only; use system.shutdown to stop engine"}`.
>   It never returns a `shutdown` field (contractually asserted in `api::tests`).
> - `system.shutdown` is the **only** way to stop the process. Native: fires the graceful hook
>   (send RELEASE -> flush the pcap queue -> `exit(0)`), response `{"shutdown":true,...}`.
>   Sim: no hook is injected, so it reports `{"shutdown":false,"note":"no shutdown hook (sim mode)"}` and
>   the process keeps running — honest reporting, not a failure.
> - **Never use `devices.stop_all` to end a run.** Pre-S502b builds wired it to the shutdown hook, so
>   scripts written against that assumption either kill the engine (old builds) or silently leave it
>   running (current builds). Stop the engine with `system.shutdown`; restart devices individually with
>   `devices.stop` / `devices.start` when you only need a device-level re-registration.

## CLI

~~~text
devsim serve                      # sim mode: fake DHCP server, in-memory stack
devsim serve --native --nic <name> --mac <MAC> [options]

  --port N              HTTP API port (default 8788)
  --devices N           number of virtual devices (default 50)
  --rate N              DHCP admission pacing, devices/second (default 20)
  --mac-override ID:MAC comma-separated; ID is 1-based or DeviceNNNN
  --no-dual-lease       single-lease semantics (default: dual-ACK aware)
  --dual-delay-ms N     delay for the second ACK
  --no-api              run without the HTTP API (3 threads total)
~~~

## Development

~~~bash
cargo build -p devsim-engine --features native --release      # engine
cargo test                                                   # workspace unit tests
cargo run -p devsim-engine --example selftest                # sim-mode end-to-end check
~~~

- The workspace has one entry binary: `crates/devsim-engine` (bin name `devsim`). The other crates are the
  shared protocol crate (`proto`), a pcap device spike, a DORA walk-through CLI, and two crash reproducers kept
  as evidence for the concurrency constraints above.
- `docs/` holds design notes and the spike investigations that led to the current architecture.
- Internal test-bench operations notes (rig-specific ports, acceptance sheets) and the original AI developer
  guide are intentionally **not** part of this public tree; keep them local if you work on the rig.

## Repository layout
~~~text
rust/
  Cargo.toml               workspace
  crates/devsim-engine/    engine binary (binary name: devsim)
  crates/proto/            DHCP/Modbus packet types
  crates/spike-pcap-device/  pcap device spike
  crates/dora-cli/         DORA walk-through helper
  crates/av-repro*/        access-violation reproducers (kept for the concurrency constraints below)
  docs/                    design notes, spiked investigations, acceptance baselines
  scripts/                 helper launch scripts (PowerShell)
source/                    Python implementation (historical record)
  src/                     core/DHCP/Modbus + Tk GUI
  scripts/                 build/packaging helpers (Nuitka)
  docs/                    original manual / design notes
~~~

## Architecture constraints (read before changing the data path)

1. **pcap is single-threaded.** RX, TX and stack polling all happen on the engine tick thread; touching a pcap
   handle from another thread crashes (WSA/access violation reproduced in `av-repro*`).
2. **tokio must be `current_thread`.** `wpcap.dll` + a multi-thread runtime crashes the process.
3. **Never build into the same `target*` dir while an engine built from it is running** — Windows locks the exe
   and the linker/`cargo` may kill the running process. Use a separate `--target-dir` during live rounds.
4. **Virtual subnet must not collide with the host.** Devices live on a virtual /24 that the OS must not own
   (otherwise the host stack answers instead of devsim).

## Tests

~~~bash
cargo test                       # unit tests (proto codecs, registry, RPC contract, memory bank)
cargo run -p devsim-engine --example selftest   # sim-mode end-to-end self test
~~~

## Python implementation (historical)

`source/` is the original Python simulator (Tk GUI + headless runner). It is retained for reference: the DHW/Modbus
protocol details, the device store format and the delay-pool behaviour were the baseline the Rust engine was
validated against. Running it requires its own virtualenv with `scapy`; see `source/README.md`.

## License

MIT (see `Cargo.toml` workspace metadata). Note: this is **lab equipment** — it answers DHCP/ARP for a virtual
subnet it is told to own. Do not run it on a network you do not control.
