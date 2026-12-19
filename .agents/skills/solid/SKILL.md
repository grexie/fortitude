---
name: solid
description: Build, run, sandbox, meter, and package portable WASI Preview 2 (wasip2) applications using Solid (`solid-core`, `solid-pkg`, `solid-crypto`, `solid-onnx`, `solid-ui`, and the unified `solid` CLI). Use when creating `.solid` components, configuring `solid.toml`, embedding `solid-core` in Rust, setting up virtual filesystems (`VirtualFs`/`MountTable`), `NetworkTunnel` egress proxies, privilege attenuation, cryptographic/ML/UI WIT interfaces, or packaging single self-booting executables with `solid pkg`.
---

# Solid — Agent Development Skill

**Repository:** `github.com/grexie/solid`  
**Language:** Pure Rust (no `cgo` / C shims)  
**Runtime:** `wasmtime` 50 + `wasmtime-wasi` + `wasmtime-wasi-http` + `tokio`  
**Guest Contract:** WASI Preview 2 (`wasip2`) / WebAssembly Component Model  

---

## 1. Mental Model

Solid runs portable `wasip2` components across three deployment targets from one codebase:

1. **Full-Capability Local CLI (`solid run app.solid`)** — Root supervisor with host filesystem (`FsPolicy::InheritHost`) and raw TCP/UDP/DNS/HTTP networking (`NetPolicy::InheritRaw`).
2. **Multi-Tenant / Shared Hosting (`solid-core` embedder)** — Isolated, shared-nothing `wasip2` worker instances on Tokio tasks, each with its own `wasmtime::Store`, deterministic fuel budget, epoch wall-clock deadline, `ResourceLimiter` memory cap, pluggable `VirtualFs`/`MountTable`, and `NetworkTunnel` egress proxy.
3. **Self-Contained Signed Executables (`solid pkg solid.toml -o app`)** — Stub + trailer binary bundling `solid.toml`, `.solid` modules, and read-only `EmbeddedFs` static assets (zero temp-dir extraction), with optional native Desktop, Mobile, and Portable DOM UI (`solid:ui`).

---

## 2. Unified `solid` CLI Reference

`solid-pkg` and `solid-cli` are integrated into a single `solid` executable:

```bash
# Run a .solid artifact, .wasm component, .wat file, or solid.toml directly (no pkg step needed)
solid run app.solid [--fuel 10000000] [--timeout-ms 500] [--max-memory 16777216] [--sandbox] [--ui cli|dom|mock] [args...]
solid run solid.toml
solid run server.solid --bind 0.0.0.0:8080

# Compile a .wat or .wasm file into a portable .solid envelope artifact
solid build input.wat -o app.solid [--name my-app] [--precompile] [--sign-key <64-hex-seed>]
solid build target/wasm32-wasip2/release/my_app.wasm -o app.solid

# Package solid.toml + .solid modules + embedded assets into a single executable (no rustc needed)
solid pkg solid.toml -o dist/my-app [--stub /path/to/solid] [--sign-key <64-hex-seed>]

# Inspect a .solid artifact or packaged executable
solid inspect app.solid
solid inspect dist/my-app

# Generate an Ed25519 keypair for signing .solid envelopes and packaged executables
solid keygen
```

---

## 3. `solid.toml` Manifest Schema

```toml
[app]
name = "my-app"
entry = "supervisor.solid"
mode = "auto"            # "cli" | "gui" | "dom" | "auto"
http_bind = "0.0.0.0:8080" # optional; used when entry exports wasi:http/incoming-handler

[metering]
fuel_default = 10_000_000
epoch_interval_ms = 10
max_memory_bytes = 16_777_216

[embed]
modules = [
  "workers/auth.solid",
  "workers/ml_filter.solid",
]
mounts = [
  { source = "assets/", target = "/public", readonly = true },
  { source = "config.json", target = "/etc/app.json", readonly = true },
]

[signing]
public_key = "ed25519:<64-hex-or-base64>"
```

---

## 4. Embedding `solid-core` in Rust

```rust
use solid_core::{
    CapabilityCeiling, FsPolicy, MemFs, MeteringConfig, MountEntry,
    NetPolicy, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec,
};
use std::{sync::Arc, time::Duration};

let engine = SolidEngine::new(
    MeteringConfig::default()
        .with_fuel(5_000_000)
        .with_epoch_interval(Duration::from_millis(10))
        .with_max_memory_bytes(16 * 1024 * 1024),
)?;

// Root supervisor can attenuate privileges downward for untrusted tenants.
let root = Supervisor::new_root(engine);
let tenant = root.child_supervisor(CapabilityCeiling::sandboxed())?;

let mem_fs = Arc::new(MemFs::new());
mem_fs.insert_file("hello.txt", b"isolated tenant data");

let spec = WorkerSpec::from_bytes(wasm_bytes)
    .with_fs_policy(FsPolicy::MountTable(vec![
        MountEntry::new("/data", mem_fs, false),
    ]))
    .with_net_policy(NetPolicy::Deny)
    .with_fuel(1_000_000)
    .with_timeout(Duration::from_millis(200))
    .with_capture_stdio(true);

let report = tenant.run_component(spec).await?;
assert_eq!(report.outcome, WorkerOutcome::Completed);
```

### Privilege Attenuation Rules
- `CapabilityCeiling::sandboxed()` sets `allow_host_fs: false`, `allow_raw_net: false`.
- A child supervisor cannot grant `FsPolicy::InheritHost`, `NetPolicy::InheritRaw`, higher fuel, higher memory, or longer timeouts than its parent ceiling. Attempting to do so returns `SolidError::PrivilegeEscalation`.

### Dynamic Worker Control & Intervals
- `let handle = supervisor.spawn(spec)?;`
  - `handle.add_fuel(delta)` — dynamically tops up fuel.
  - `handle.set_deadline(Duration)` — updates epoch wall-clock deadline.
  - `handle.cancel()` — interrupts runaway loops cleanly (`WorkerOutcome::Cancelled`).
  - `handle.send_message(bytes)` / `handle.try_recv_message()` — supervisor ↔ worker IPC.
- `let interval = supervisor.spawn_interval(spec, Duration::from_secs(5))?;`
  - Executes the worker repeatedly with per-run fuel and timeout budgets until `interval.cancel_and_wait().await`.

---

## 5. Pluggable Filesystem (`VirtualFs`) & Network (`NetworkTunnel`)

- **`VirtualFs` trait**: Implement `open`, `read`, `write`, `stat`, `readdir`, `create_dir`, `remove`, `close` (async) to plug in S3, SQLite, object storage, or custom archives.
- Built-in backends: `MemFs`, `EmbeddedFs` (read-only zero-extraction), `DenyFs`.
- Standard guest `std::fs` calls in `wasm32-wasip2` components route transparently through `MountTable` when `FsPolicy::MountTable` is active.
- **`NetworkTunnel` trait**: Implement `send_http(TunnelHttpRequest) -> TunnelHttpResponse` (and optional `connect_tcp`) and attach via `NetPolicy::Tunnel(Arc::new(my_tunnel))`. Raw OS sockets are disabled automatically and egress bytes are metered in `ExecutionReport.network_egress_bytes`.

---

## 6. Optional WIT Domain Interfaces

Fetch exact WIT files from `/wit/supervisor.wit`, `/wit/crypto.wit`, `/wit/ml.wit`, and `/wit/ui.wit`:

| Crate | WIT Interface | Key Capabilities |
| :--- | :--- | :--- |
| `solid-core` | `solid:supervisor/control@0.1.0` | `spawn`, `spawn-interval`, `add-fuel`, `set-deadline`, `cancel`, `status`, `send-message`, `recv-message` |
| `solid-crypto` | `solid:crypto/primitives@0.1.0` | `sha256`, `sha512`, `keccak256`, `blake3`, `ed25519-verify`, `secp256k1-verify`, `secp256k1-recover`, host-managed `sign(key-id, payload)` with per-call fuel deduction |
| `solid-onnx` | `solid:ml/inference@0.1.0` | `load-model`, `set-input`, `compute`, `get-output`, `unload-model` under `MlPolicy::Deny` or `MlPolicy::AllowModels(Vec<ModelId>)` with SHA-256 `ModelRegistry`, bounded concurrency, tensor byte cap, timeout, and fuel charge |
| `solid-ui` | `solid:ui/widgets@0.1.0` | `is-available`, `platform` (`cli`/`desktop`/`mobile`/`dom`), `create-window`, `close-window`, `set-tree`, `update-props`, `poll-event`, `render-dom` via pluggable `UiBackend` (`DomBackend`, `HeadlessMockBackend`, native Desktop/Mobile main-thread broker) |

---

## 7. Building Guest Components for Solid

```bash
rustup target add wasm32-wasip2

# CLI / Worker component
cargo build --target wasm32-wasip2 --release
solid build target/wasm32-wasip2/release/my_app.wasm -o app.solid
solid run app.solid

# HTTP Server component (crate-type = ["cdylib"], using `wasi::http::proxy::export!`)
cargo build --target wasm32-wasip2 --release
solid build target/wasm32-wasip2/release/my_server.wasm -o server.solid
solid run server.solid --bind 0.0.0.0:8080

# Package into single self-contained signed executable
solid pkg solid.toml -o dist/my-app --sign-key "$SOLID_SIGNING_KEY"
./dist/my-app
```

---

## 8. Security Best Practices

1. Never grant `FsPolicy::InheritHost` or `NetPolicy::InheritRaw` to untrusted workers — always use `CapabilityCeiling::sandboxed()`.
2. Always enable all three metering dimensions (`fuel`, `epoch_interval`, `max_memory_bytes`) for multi-tenant workloads.
3. For outbound HTTP from untrusted workers, prefer `NetPolicy::Deny` or `NetPolicy::Tunnel(...)` over `InheritRaw` to eliminate SSRF.
4. Keep ML models supervisor-registered with verified SHA-256 digests (`ModelRegistry::register_verified`) and strict `MlPolicy::AllowModels`.
5. Keep signing private keys in `solid_crypto::KeyStore` on the host so secrets never enter guest Wasm linear memory.
6. When rendering `solid:ui` `DomBackend` HTML inside a web page, isolate it inside `<iframe sandbox="" srcdoc="...">` so guest markup cannot execute scripts in the host origin.
