<p align="center">
  <img src="docs/assets/logo.svg" alt="FirmLens logo" width="110" />
</p>
<h1 align="center">FirmLens</h1>

<p align="center">
  <strong>Firmware-aware static security analysis for IoT &amp; SmartHome · Redaction by construction</strong>
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Status-Initial_Demo-08CE88?style=flat-square" alt="Initial Demo" />
  <img src="https://img.shields.io/badge/JSON_Schema-2.2-32d2f2?style=flat-square&logo=json&logoColor=white" alt="JSON Schema 2.2" />
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_macOS_%7C_Windows-4b5563?style=flat-square" alt="Cross Platform" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square&logo=opensourceinitiative&logoColor=white" alt="MIT License" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-Stable_%7C_2021-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust Stable" />
  <img src="https://img.shields.io/badge/Axum-0.8.9-232323?style=flat-square&logo=rust&logoColor=white" alt="Axum 0.8.9" />
  <img src="https://img.shields.io/badge/Tokio-1.54.0-663399?style=flat-square&logo=rust&logoColor=white" alt="Tokio 1.54.0" />
  <img src="https://img.shields.io/badge/React-19.3.1-20232A?style=flat-square&logo=react&logoColor=61DAFB" alt="React 19.3.1" />
  <img src="https://img.shields.io/badge/TypeScript-5.7.3-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript 5.7.3" />
  <img src="https://img.shields.io/badge/Vite-6.4.5-646CFF?style=flat-square&logo=vite&logoColor=white" alt="Vite 6.4.5" />
  <img src="https://img.shields.io/badge/Node.js-22.12%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js 22.12+" />
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3" />
  <img src="https://img.shields.io/badge/Playwright-1.65.0-2EAD33?style=flat-square&logo=testinglibrary&logoColor=white" alt="Playwright 1.65.0" />
  <img src="https://img.shields.io/badge/Docker-Optional-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Binwalk-3.1.0-4b5563?style=flat-square&logo=linux&logoColor=white" alt="Binwalk 3.1.0" />
</p>

**FirmLens** is a deterministic static security analysis toolkit that detects hardcoded credentials, exposed cryptographic keys, and unsafe network/cloud configuration in **IoT and SmartHome firmware**: unpacked rootfs directories, `.tar` / `.tar.gz` / `.tgz` / `.zip` archives, and `.bin` / `.img` / `.fw` / `.chk` / `.pat` images.

Built as an MSc cybersecurity research project, it consists of a Rust engine (`firmlens-core`), a CLI (`firmlens-cli`), an optional Docker-isolated Binwalk v3 identifier, and a local web app (`firmlens-api` + `web/`) with English/Polish UI.

> [!IMPORTANT]
> **Redaction by construction:** FirmLens never executes firmware, never validates credentials against live network services, and never includes secret values, private-key bodies, or reversible encodings in reports, logs, or the UI.

---

## Preview

<p align="center">
  <img src="docs/assets/dashboard-preview.png" alt="FirmLens dashboard showing scan results for a router firmware image" width="100%" />
</p>

## Architecture & Tech Stack

| Layer | Technology | Role |
|:------|:-----------|:-----|
| Core engine | ![Rust](https://img.shields.io/badge/Rust-000000?style=flat-square&logo=rust&logoColor=white)<br>`firmlens-core` | Bounded `TAR` / `TAR.GZ` / `ZIP` ingestion, Zip-Slip protection, contextual rule evaluation, Schema `2.2` reports |
| Pattern matching | ![aho-corasick](https://img.shields.io/badge/aho--corasick-1F2937?style=flat-square&logo=rust&logoColor=white) ![regex](https://img.shields.io/badge/regex-1F2937?style=flat-square&logo=rust&logoColor=white) | Multi-pattern scan of binary streams; structural matching of PEM blocks, URIs, and config assignments |
| Archive safety | ![tar](https://img.shields.io/badge/tar-1F2937?style=flat-square&logo=rust&logoColor=white) ![flate2](https://img.shields.io/badge/flate2-1F2937?style=flat-square&logo=rust&logoColor=white)<br>![walkdir](https://img.shields.io/badge/walkdir-1F2937?style=flat-square&logo=rust&logoColor=white) ![tempfile](https://img.shields.io/badge/tempfile-1F2937?style=flat-square&logo=rust&logoColor=white) | Streaming decompression (`BoundedReader`), symlink rejection, atomic temp-workspace cleanup |
| CLI | ![clap](https://img.shields.io/badge/clap-1F2937?style=flat-square&logo=rust&logoColor=white)<br>`firmlens-cli` | Deterministic terminal/JSON output, safe `--output` (`create_new`), exit codes `0/1/2/3` |
| Local API | ![Axum](https://img.shields.io/badge/Axum-232323?style=flat-square&logo=rust&logoColor=white) ![Tokio](https://img.shields.io/badge/Tokio-663399?style=flat-square&logo=rust&logoColor=white)<br>`firmlens-api` | Loopback-only REST API (`127.0.0.1:8787`), `Host`/`Origin` validation, 128 MiB bounded uploads, report diffing |
| Web frontend | ![React 19](https://img.shields.io/badge/React_19-20232A?style=flat-square&logo=react&logoColor=61DAFB) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white)<br>![Vite](https://img.shields.io/badge/Vite-646CFF?style=flat-square&logo=vite&logoColor=white) | SPA dashboard, Sonar-style inspector, `EN/PL` localization, Version Diff |
| Firmware unpacking | ![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white) ![Binwalk 3.1.0](https://img.shields.io/badge/Binwalk_3.1.0-4b5563?style=flat-square&logo=linux&logoColor=white) | Optional signature ID and `--matryoshka` extraction in a network-disabled, capability-dropped container |
| Tooling | ![Python 3 (stdlib)](https://img.shields.io/badge/Python_3_%28stdlib%29-3776AB?style=flat-square&logo=python&logoColor=white)<br>![Playwright](https://img.shields.io/badge/Playwright-2EAD33?style=flat-square&logo=testinglibrary&logoColor=white) | Fixture generation, USB/dropzone watcher, CLI/API parity check, E2E browser tests |

---

## Quick Start

**Prerequisites:** Rust (stable, via [rustup](https://rustup.rs/)), Node.js 22.12+ with `npm`, Python 3. Docker is optional (only for Binwalk).

```bash
python3 scripts/task.py dev      # or: make dev (Linux/macOS)
```

This generates synthetic firmware archives, starts the local API (`127.0.0.1:8787`) and the USB/dropzone watcher, and launches the web UI at **http://127.0.0.1:5173**. Upload any archive or image from `generated-fixtures/`, for example:

- `rpi4-smarthome-hub-v1.tar.gz` (vulnerable SmartHome hub) and `rpi4-smarthome-hub-v2-hardened.tar.gz` (hardened release for Version Diff)
- `smart-ipcam-v1.zip` (vendor `.zip` archive) and `router-ota-image.bin` (binary OTA image)
- `vulnerable.tar`, `hardened.tar.gz`, `benign.tar`

<details>
<summary><strong>Manual start (2 terminals)</strong></summary>

**Terminal 1 — backend API:**

```bash
cargo build --workspace --locked
python3 scripts/generate_archives.py
cargo run -p firmlens-api --locked
```

**Terminal 2 — web frontend:**

```bash
cd web
npm ci
npm run dev
```

</details>

---

## Command-Line Interface

```bash
# Optional: install `firmlens` into ~/.cargo/bin
cargo install --path crates/firmlens-cli --locked

# List all detection rules with CWE, OWASP IoT Top 10 and ETSI mappings
cargo run -p firmlens-cli -- rules list

# Scan a directory or archive (terminal output, or --format json for Schema 2.2)
cargo run -p firmlens-cli -- scan fixtures/vulnerable
cargo run -p firmlens-cli -- scan generated-fixtures/hardened.tar.gz --format json

# Save a JSON report to a new file (never overwrites existing files)
cargo run -p firmlens-cli -- scan fixtures/vulnerable --output report.json
```

Resource and ingestion limits are configurable: `--max-input-bytes`, `--max-expanded-bytes`, `--max-extracted-files`, `--max-extraction-depth`, `--ingestion-timeout-ms`.

| Exit code | Meaning |
| :---: | :--- |
| `0` | **Full scoped coverage**, no error (findings allowed unless `--fail-on-findings` is set). |
| `1` | **Fatal error**: invalid input path, unsafe output path, or report write failure. |
| `2` | **Partial coverage** (a file was excluded, skipped, or truncated) or a CLI syntax error. |
| `3` | **Actionable findings** on a full scoped scan with `--fail-on-findings` enabled. |

---

## Optional: Isolated Binwalk v3

Binwalk `3.1.0` runs strictly inside an unprivileged Docker container (`--network none`, `--read-only`, `--cap-drop ALL`, memory/PID/CPU limits), so the host is never exposed to parser vulnerabilities.

```bash
docker build -t firmlens-binwalk:3.1.0 containers/binwalk

# Signature identification only
cargo run -p firmlens-cli -- scan generated-fixtures/signature-test.bin --binwalk --format json

# Unpack an opaque image, then scan the extracted tree
cargo run -p firmlens-cli -- scan generated-fixtures/router-ota-image.bin --binwalk-extract --format json
```

> [!NOTE]
> Identified signatures are reported separately from extracted files. If Docker is unavailable, FirmLens records `unavailable` and never falls back to unsandboxed host execution. Details: [docs/BINWALK.md](docs/BINWALK.md).

---

## Detection Rules (`FL001`–`FL012`)

<details>
<summary><strong>Rule table with CWE, OWASP IoT Top 10 and ETSI EN 303 645 mappings</strong></summary>

| Rule ID | IoT Vector | Subject | MITRE CWE | OWASP IoT Top 10 | ETSI EN 303 645 |
| :---: | :---: | :--- | :---: | :---: | :---: |
| **FL001** | `Auth` | Hardcoded Password Assignment | `CWE-798` | `I1` Weak/Hardcoded Passwords | `5.1-1` |
| **FL002** | `Cloud` | Exposed MQTT Broker Credentials | `CWE-798` | `I1` Weak/Hardcoded Passwords | `5.1-1` |
| **FL003** | `TLS/Key` | Embedded Private Key Block (PEM) | `CWE-321` | `I3` Insecure Ecosystem Interfaces | `5.4-1` |
| **FL004** | `Auth` | Hardcoded API Key or Bearer Token | `CWE-798` | `I3` Insecure Ecosystem Interfaces | `5.4-1` |
| **FL005** | `Auth` | Generic Embedded Secret Assignment | `CWE-798` | `I1` Weak/Hardcoded Passwords | `5.4-1` |
| **FL006** | `Net/URI` | Credentials Embedded in Service URI | `CWE-522` | `I7` Insecure Data Transfer | `5.8-2` |
| **FL007** | `TLS/Key` | TLS Certificate Verification Disabled | `CWE-295` | `I7` Insecure Data Transfer | `5.8-1` |
| **FL008** | `Net/URI` | Anonymous Service Access Enabled | `CWE-287` | `I2` Insecure Network Services | `5.5-5` |
| **FL009** | `Net/URI` | Default or Weak SNMP Community String | `CWE-798` | `I2` Insecure Network Services | `5.1-1` |
| **FL010** | `Cloud` | Device-to-Cloud Shared Access Secret | `CWE-798` | `I3` Insecure Ecosystem Interfaces | `5.4-1` |
| **FL011** | `Cloud` | Factory Provisioning / Bootstrap Secret | `CWE-798` | `I4` Lack of Secure Update Mechanism | `5.1-2` |
| **FL012** | `Cloud` | Embedded Cloud Service Account Secret | `CWE-798` | `I3` Insecure Ecosystem Interfaces | `5.4-1` |

</details>

Every inspected candidate gets an explicit status:

- `confirmed_by_structural_rule` and `likely_secret` — **actionable** (e.g. a complete PEM private key block, or a high-score credential assignment in a config context).
- `requires_review` — ambiguous, needs human inspection.
- `benign_or_suppressed` — matches a sensitive key name but is **proven safe by context**, recorded with an explicit reason: `env_or_template_reference`, `external_secret_reference`, `safe_configuration_value`, `public_certificate_or_key`, `placeholder_value` / `empty_value`, or `uri_without_credentials`.

See [docs/DETECTION.md](docs/DETECTION.md) for the evidence-signal policy.

---

## Validation

| Synthetic fixture | Actionable | Review | Suppressed | Coverage | Exit code |
| :--- | :---: | :---: | :---: | :--- | :---: |
| `fixtures/vulnerable` | **12** | 0 | 5 | Partial | `2` |
| `fixtures/hardened` | **0** | 0 | **12** | Partial | `2` |
| `fixtures/benign` | **0** | 1 | **6** | **Full** | `0` |

*Exit code `2` for `vulnerable` and `hardened` comes only from one excluded example `.md` file (partial coverage), not from an error.*

<details>
<summary><strong>Run the full verification suite</strong></summary>

```bash
# Rust: formatting, linting, build, tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked

# End-to-end CLI <-> HTTP API report parity
python3 scripts/check_web_workflow.py

# Frontend: unit tests, typecheck, production build
cd web && npm test && npm run typecheck && npm run build
```

</details>

More: [Evaluation Protocol](docs/EVALUATION.md) · [Validation Log](docs/VALIDATION.md)

---

## Roadmap

Milestones 1–5 are complete: core engine and Schema 2.2, lexical-contextual IoT detection (`FL001`–`FL012`), CLI with a reproducible fixture corpus, sandboxed Binwalk v3, and the local Axum API with the React workbench. Full history in [docs/ROADMAP.md](docs/ROADMAP.md).

**Planned:**

- [ ] Isolated container extraction for read-only SquashFS / JFFS2 / UBIFS partition images.
- [ ] Structural parsers for UCI (OpenWrt), systemd unit drop-ins, and device-tree blobs (`.dtb`).
- [ ] SARIF 2.1.0 export for CI/CD supply-chain pipelines.

---

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Threat Model](docs/THREAT_MODEL.md) · [Detection Policy](docs/DETECTION.md) · [Reporting & Schema](docs/REPORTING.md) · [Binwalk Isolation](docs/BINWALK.md) · [Web App & API](docs/WEB_APPLICATION.md) · [Evaluation](docs/EVALUATION.md) · [Validation](docs/VALIDATION.md) · [Roadmap](docs/ROADMAP.md)

## License

Released under the [MIT License](LICENSE).
