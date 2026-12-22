# keys-core

The open-source Rust core of the **Keys** password manager: the vault
engine, device pairing and account identity, device-to-device sync, and
the FFI surface its client applications build on.

It builds on the public
[`keepass-core`](https://github.com/Marmaladesoul/keepass-core) KDBX
library and exposes a stable, uniffi-generated API that the Keys client
applications consume.

## Workspace layout

```
keys-core/
├── crates/
│   ├── keys-engine/        vault model + SQLCipher-backed query/mutation engine
│   ├── keys-ffi/           uniffi FFI facade consumed by the Keys clients
│   ├── keys-pairing/       code-authenticated pairing, key sets, and sealing to devices
│   ├── keys-account/       account identity: enrolment, device removal, recovery, backup
│   ├── keys-sync/          per-vault sync session lifecycle
│   ├── keys-iroh-sync/     iroh-based device-to-device sync transport
│   └── uniffi-bindgen-swift/  uniffi Swift binding generator
├── keyhole/                headless test driver for the FFI seam
├── formal/                 ProVerif models of the pairing, sealing, removal and backup protocols
├── fuzz/                   cargo-fuzz targets
└── bindgen/                binding-regeneration scripts
```

## Building

`keys-core` depends on `keepass-core` and `keepass-merge` as **git
dependencies** on the public repo, so a clean clone builds directly — no
side-by-side checkout required:

```sh
git clone https://github.com/Marmaladesoul/keys-core
cd keys-core
cargo build --workspace
```

It is **not published to crates.io**: it's consumed by the Keys client
applications (and depended on via git), not distributed as a registry
crate.

### Checking a change

`scripts/gates.sh` runs every gate CI runs on a pull request, in CI's order, and stops at the first failure; CI calls the same script for each of its steps, so a branch that passes locally, with the tool versions CI pins, passes CI. `scripts/gates.sh GATE...` runs single gates (`--list` names them), and `--quick` runs a faster subset that is not CI-equivalent. The script's header lists the local tools it needs.

## keyhole

`keyhole/` is a headless test driver that exercises the same `keys-ffi`
seam the client applications use, minus the UI. It is the default entry
point for proving behaviour changes (CRUD, recycle bin, sync, conflict
handling, import/export) independently of any GUI. See
[`keyhole/DESIGN.md`](keyhole/DESIGN.md).

## Security

This is a password manager's core. Please report security issues
privately — see **[SECURITY.md](SECURITY.md)**.

## Contributing

External code contributions are not accepted, but security reports are
welcome. See **[CONTRIBUTING.md](CONTRIBUTING.md)**.

## Licence

keys-core is licensed under the **GNU General Public License v3.0 only**
— see [LICENSE](LICENSE).

It builds on
[`keepass-core`](https://github.com/Marmaladesoul/keepass-core), which is
separately available under `MIT OR Apache-2.0`.
