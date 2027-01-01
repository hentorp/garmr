<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: CC-BY-4.0
-->

# Dependency license & advisory report

Generated from `cargo metadata --locked --all-features` (834 packages, 810 of them third-party) and
`cargo deny` / `cargo audit`. See [`../../THIRD_PARTY_LICENSES.md`](../../THIRD_PARTY_LICENSES.md)
for the per-crate list and [`../../supply-chain/sbom.cdx.json`](../../supply-chain/sbom.cdx.json)
for the CycloneDX SBOM.

## License posture

Garmr's own crates are **AGPL-3.0-only**. Every third-party dependency declares a
license with a permissive or AGPL-compatible option; **no dependency has an
unknown/undeclared license**. `cargo deny check` reports **licenses: ok, bans: ok,
sources: ok** (all third-party sources are crates.io).

### License histogram (dependencies, all features)

```
    344 MIT OR Apache-2.0
    156 MIT
     99 Apache-2.0
     58 Apache-2.0 OR MIT
     31 MIT/Apache-2.0
     18 Unicode-3.0
     14 Unlicense OR MIT
     10 BSD-3-Clause
      7 Unlicense/MIT
      6 Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT
      6 Apache-2.0/MIT
      5 Zlib OR Apache-2.0 OR MIT
      4 ISC
      3 Apache-2.0 OR ISC OR MIT
      3 MIT OR Zlib OR Apache-2.0
      3 MPL-2.0+
      3 Zlib
      2 (MIT OR Apache-2.0) AND Unicode-3.0
      2 0BSD OR MIT OR Apache-2.0
      2 Apache-2.0 OR MIT OR Zlib
      2 BSD-2-Clause
      2 BSD-2-Clause OR Apache-2.0 OR MIT
      2 BSD-3-Clause AND BSD-2-Clause
      2 BSD-3-Clause OR MIT OR Apache-2.0
      2 CC0-1.0 OR MIT-0 OR Apache-2.0
      2 MIT OR Apache-2.0 OR LGPL-2.1-or-later
      1 (MIT OR Apache-2.0) AND Apache-2.0
      1 0BSD
      1 Apache-2.0 / MIT
      1 Apache-2.0 / MIT / MPL-2.0
      1 Apache-2.0 AND ISC
      1 Apache-2.0 AND MIT
      1 Apache-2.0 OR BSL-1.0
      1 Apache-2.0 OR GPL-2.0-only
      1 Apache-2.0 WITH LLVM-exception
      1 BSD-3-Clause AND MIT
      1 BSD-3-Clause/MIT
      1 CC0-1.0
      1 CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception
      1 CDLA-Permissive-2.0
      1 LGPL-3.0 OR MPL-2.0
      1 MIT AND BSD-3-Clause
      1 MIT OR Apache-2.0 OR BSD-1-Clause
      1 MIT OR Apache-2.0 OR Zlib
      1 MIT/BSD-3-Clause
      1 MPL-2.0
      1 bzip2-1.0.6
      1 zlib-acknowledgement OR MIT
```

A few dependencies offer copyleft options alongside permissive ones
(`LGPL-3.0 OR MPL-2.0`, `Apache-2.0 OR GPL-2.0-only`, `MIT OR Apache-2.0 OR
LGPL-2.1-or-later`); the permissive/AGPL-compatible option is selected, and
file-level copyleft (`MPL-2.0`) is acceptable in an AGPL combined work.

## RustSec advisories — reviewed

`cargo audit` / `cargo deny check advisories` findings. These are documented
follow-ups, not silently ignored; each exception carries a reachability argument
and a named clearing condition in [`../../deny.toml`](../../deny.toml).

> RustSec is narrower than GitHub's advisory database. A green `cargo deny check`
> is **not** proof that no advisory applies — triage Dependabot alerts alongside
> it. See [`../supply-chain.md`](../supply-chain.md).

| ID | Crate | Severity in Garmr's usage | Remediation |
|---|---|---|---|
| RUSTSEC-2026-0041 | lz4_flex 0.10.0 | **Not in any shipped build** — reached only via the optional `garmr-graph/cozo` feature, and never called there | `swapvec` moves off lz4_flex 0.10, or the cozo backend goes |
| RUSTSEC-2026-0194, -0195 | quick-xml 0.39.4 | **Low** — denial of service on crafted XML, reached only through responses from the operator-configured S3 endpoint | `garmr-retention` moves to `object_store` 0.14 |

### Unsound-API notices (not failed by `cargo deny`)

`arrow-data 59.3.1` (RUSTSEC-2026-0442), `rustix 1.1.5` (RUSTSEC-2026-0486) and
`lru 0.16.4` (RUSTSEC-2026-0253), all transitive. The first two have fixed releases
and clear with a lockfile update;
`lru` clears when tantivy moves to a fixed release.

### Unmaintained-crate warnings (informational)

`adler 1.0.2` (RUSTSEC-2025-0056), `bincode 1.3.3` (RUSTSEC-2025-0141),
`fxhash 0.2.1` (RUSTSEC-2025-0057), `paste 1.0.15` (RUSTSEC-2024-0436),
`humantime 2.4.0` (RUSTSEC-2026-0542), `chrono 0.4.45` (RUSTSEC-2026-0543),
`chrono-tz` (RUSTSEC-2026-0555) and `chrono-tz-build 0.2.1` (RUSTSEC-2026-0559).
These are status notices, not vulnerabilities, and none has a fixed release to
move to. `chrono` is also a direct dependency and is required by arrow and
datafusion.

## Reproduce

```bash
cargo deny check
cargo audit
bash scripts/sbom.sh supply-chain/sbom.cdx.json
```
