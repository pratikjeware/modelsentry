# Architecture

The target architecture is described in the
[project plan](https://github.com/pratikjeware/modelsentry#3-architecture). This page
documents what was built (M0 to M6) and how it fits that plan.

## Components: corpus (M0)

```mermaid
flowchart LR
    subgraph cli["modelsentry CLI (typer)"]
        build["corpus build"]
        verify["corpus verify"]
        cat["corpus catalogue"]
    end
    subgraph corpus["modelsentry.corpus (pure, no I/O)"]
        catalogue["catalogue.py<br/>ordered Sample list"]
        asm["pickle_asm.py<br/>opcode assembler"]
        writers["pickles / containers / keras /<br/>gguf / safetensors / templates"]
        payloads["payloads.py<br/>defanged canaries"]
    end
    io["build.py<br/>write + verify (I/O boundary)"]
    disk[("corpus/generated/<br/>artifacts + labels.csv")]
    settings["config.py<br/>pydantic-settings"]
    log["log.py<br/>text / JSON logging"]

    build --> io
    verify --> io
    cat --> io
    io --> catalogue
    catalogue --> writers
    writers --> asm
    writers --> payloads
    io <--> disk
    cli --> settings
    cli --> log
```

| Module | Responsibility |
|---|---|
| `modelsentry/cli.py` | Typer app; parses options, resolves settings, renders results with `rich`, maps `ModelSentryError` to exit code 1. |
| `modelsentry/config.py` | Typed settings (`MODELSENTRY_*` env vars, `.env`). |
| `modelsentry/log.py` | Logging to stderr, optional one-line JSON records. |
| `modelsentry/errors.py` | Root exception `ModelSentryError`. |
| `modelsentry/corpus/pickle_asm.py` | Writes pickle opcodes for protocols 0-5. Cannot load anything. |
| `modelsentry/corpus/payloads.py` | The defanged callables and canary arguments. |
| `modelsentry/corpus/pickles.py` | Malicious pickle techniques; benign pickles via `pickle.dumps` of built-ins. |
| `modelsentry/corpus/containers.py` | PyTorch zip, joblib (zlib/gzip) and `.npy` wrappers. |
| `modelsentry/corpus/keras.py` | Keras 3 `.keras` zips and legacy HDF5 models (via `h5py`, write-only). |
| `modelsentry/corpus/gguf.py`, `templates.py` | Tensor-less GGUF v3 writer and chat templates (benign and SSTI). |
| `modelsentry/corpus/safetensors.py` | Valid and malformed safetensors files. |
| `modelsentry/corpus/catalogue.py` | The ordered list of samples with stable IDs and labels. |
| `modelsentry/corpus/build.py` | The only module that touches the filesystem: writes the corpus and `labels.csv`, verifies a corpus. |

Pure builders return `bytes`; only `build.py` performs I/O. That keeps every format
writer trivially testable and makes the I/O boundary the single place where input
validation (path containment, size limits) is needed.

## Data flow: `corpus build`

```mermaid
sequenceDiagram
    actor User
    participant CLI as cli.py
    participant Build as build.py
    participant Cat as catalogue.py
    participant W as format writers
    participant FS as filesystem
    User->>CLI: modelsentry corpus build --out DIR
    CLI->>Build: build_corpus(all_samples(), DIR, force)
    Build->>FS: refuse if DIR non-empty and not --force
    loop each Sample (stable order)
        Build->>Cat: sample.build()
        Cat->>W: assemble bytes (no execution)
        W-->>Build: bytes
        Build->>FS: write DIR/label/format/ID_slug.ext (path contained in DIR)
    end
    Build->>FS: write labels.csv (sha256, size, label, technique, severity)
    Build-->>CLI: rows
    CLI-->>User: summary table (stdout), logs (stderr)
```

## Data flow: `corpus verify`

`verify` treats `labels.csv` and the directory as untrusted: it caps the CSV at 1 MiB
and artifacts at 16 MiB, validates every column (enums, 64-hex SHA-256, label and
severity consistency), refuses absolute paths, `..`, backslashes and symlinks, and
checks that each resolved path stays inside the corpus root. It then compares sizes
and hashes, looks for duplicates and unlabelled files, and enforces the per-label
minimum, reporting every problem in one error.

## Components: model scanner (M1, M2)

```mermaid
flowchart LR
    subgraph cli2["modelsentry CLI"]
        scan["scan"]
        evaluate["evaluate"]
        cross["crosscheck"]
        rules["rules list / docs"]
    end
    subgraph models["modelsentry.models"]
        scanner["scanner.py<br/>walk files, open containers"]
        sniff["sniff.py<br/>magic bytes"]
        streams["streams.py<br/>bounded + zlib readers"]
        walker["pickle_scan.py<br/>symbolic opcode machine"]
        policy["policy.py + policies/pickle.yaml"]
        keras["keras_scan.py"]
        gguf["gguf_scan.py"]
        jinja["jinja_scan.py<br/>template syntax tree"]
        onnx["onnx_scan.py<br/>protobuf walker"]
        st["safetensors_scan.py"]
        limits["limits.py"]
        external["external.py<br/>subprocess wrappers"]
    end
    yara["yara/engine.py<br/>+ yara/rules/*.yar"]
    findings["findings.py<br/>Severity, Finding, ScanResult"]
    catalog["rules.py<br/>finding catalogue"]
    report["report/<br/>table, JSON, SARIF,<br/>Markdown, CycloneDX"]
    eval["evaluate.py<br/>recall / FPR vs labels.csv"]
    tools[["picklescan / modelscan / fickling<br/>(separate processes)"]]

    scan --> scanner
    evaluate --> eval --> scanner
    cross --> external --> tools
    cross --> scanner
    rules --> catalog
    scanner --> sniff
    scanner --> streams
    scanner --> walker
    scanner --> keras --> policy
    scanner --> gguf --> jinja
    scanner --> onnx
    scanner --> st
    scanner --> yara
    walker --> policy
    walker --> streams
    scanner --> limits
    walker --> findings
    findings --> catalog
    scan --> report
    evaluate --> report
    cross --> report
```

| Module | Responsibility |
|---|---|
| `modelsentry/findings.py` | `Severity` (ordered by rank), `Location` (`path:member@offset`), `Finding`, `ScanResult`. |
| `modelsentry/rules.py` | The finding catalogue (`MS-PKL-*`, `MS-KER-*`, `MS-TPL-*`, `MS-ONNX-*`, `MS-ST-*`, `MS-YAR-*`, `MS-FMT-*`, `MS-SCAN-*`) and the generator for `docs/reference/findings/`. |
| `modelsentry/models/sniff.py` | Identifies a file from its first 512 bytes (zip, tar, pickle, NumPy, gzip, zlib, bz2, xz, LZ4, HDF5, GGUF, safetensors). |
| `modelsentry/models/streams.py` | `BoundedReader` enforces the per-stream byte limit and turns corrupt-stream errors into one exception; `ChecksumReader` computes the checksum of zip members; `ZlibReader` decompresses zlib incrementally. |
| `modelsentry/models/pickle_scan.py` | The detection core: walks `pickletools.genops` with a symbolic stack and memo, resolves `STACK_GLOBAL`, follows `getattr`/`__import__` chains, scans embedded pickles and joblib arrays, and turns imports into findings. |
| `modelsentry/models/policy.py` | Loads and validates the YAML policy and classifies each import (deny wins; compat and attribute-traversal spellings). |
| `modelsentry/models/keras_scan.py`, `keras_policy.py` | Walks Keras configurations (JSON) and HDF5 attributes and links; names come from `policies/keras.yaml`, dangerous callables from the pickle policy. |
| `modelsentry/models/gguf_scan.py` | Decodes GGUF v2/v3 metadata as a stream and extracts every chat template. |
| `modelsentry/models/jinja_scan.py`, `template_library.py` | Searches a template's syntax tree for injection, with constant folding; compares it with published templates by hash. Never renders. |
| `modelsentry/models/onnx_scan.py` | Recognises and walks ONNX protobuf messages, skipping tensor data. |
| `modelsentry/models/safetensors_scan.py` | Checks safetensors headers against the reference implementation's rules. |
| `modelsentry/yara/engine.py` | Compiles the built-in YARA rules and matches them against the start of each stream (ADR 0007). |
| `modelsentry/models/scanner.py` | `Scanner.scan_file`: opens zip/tar/compressed containers, dispatches each stream, applies limits, never follows symlinks. |
| `modelsentry/models/external.py` | Runs picklescan/modelscan/fickling as subprocesses and compares their verdicts (ADR 0005). |
| `modelsentry/mcp/config_parse.py` | Reads the server list from MCP client configurations (M3, ADR 0008). Pure parsing; only `load_config` touches the filesystem. |
| `modelsentry/mcp/package_refs.py`, `package_rules.py` | Work out which packages a command line runs, and check their versions and names offline (ADR 0010). |
| `modelsentry/mcp/registry.py`, `package_meta.py` | HTTP client for npm, PyPI and OSV, and the pure checks of their answers (ADR 0011). The only network access in the package. |
| `modelsentry/mcp/static_source.py`, `semgrep/` | Runs Semgrep on server source code, and the rules it uses (ADR 0012). |
| `modelsentry/mcp/sandbox.py`, `introspect.py` | Docker command line for untrusted servers, and the MCP client that lists what they offer (ADR 0013). |
| `modelsentry/mcp/monitor.py`, `Dockerfile.sandbox`, `canary.txt` | Runs a server twice under `strace` in the sandbox and calls its tools (ADR 0015). |
| `modelsentry/mcp/tool_arguments.py` | Made-up tool arguments from a JSON Schema. |
| `modelsentry/mcp/behaviour.py` | Turns the recorded system calls into findings. Pure. |
| `modelsentry/mcp/pins.py` | Stores approved server definitions in SQLite and finds later changes (ADR 0014). |
| `modelsentry/mcp/definitions.py` | Reads captured server definitions and lists every string in them. |
| `modelsentry/mcp/visible_text.py` | Finds invisible characters and normalises text for matching. |
| `modelsentry/mcp/description_rules.py`, `shadowing.py` | Rules for one definition, and for servers that interfere with each other (ADR 0009). |
| `modelsentry/policy.py` | The project's policy file: severity that fails, own pickle lists, trusted npm scopes (M5, ADR 0017). |
| `modelsentry/changes.py` | Asks git what changed and scans it: models by content, MCP configurations by name (M5, ADR 0017). |
| `sweep/` | [Research sweep](research-sweep.md), not part of the package: `hf_sweep.py` and `mcp_registry_sweep.py` collect results in SQLite (`store.py`), `install.py` runs npm and pip in containers, `stats.py` and `analysis.ipynb` summarise (M6, ADR 0018). |
| `action.yml`, `action/` | GitHub Action: installs ModelSentry, runs `scan-changes`, uploads the SARIF report. |
| `modelsentry/evaluate.py` | Verifies a corpus and scores the scanner against `labels.csv`. |
| `modelsentry/models/provenance.py` | Hash, size and declared licence of a model file, for the bill of materials (M5). |
| `modelsentry/report/` | Rich tables, JSON (schema version 1), SARIF, Markdown, and the CycloneDX bill of materials (M5, ADR 0016). |

## Data flow: `scan`

```mermaid
sequenceDiagram
    actor User
    participant CLI as cli.py
    participant S as Scanner
    participant Sn as sniff
    participant W as pickle_scan
    participant P as policy
    User->>CLI: modelsentry scan model.pt
    CLI->>S: scan_paths([model.pt])
    S->>Sn: first 512 bytes
    Sn-->>S: Kind.ZIP
    loop each .pkl member (bounded count)
        S->>W: scan_pickles(BoundedReader(member))
        loop each opcode (genops, bounded count)
            W->>W: update symbolic stack / memo
            W->>P: classify(module, name) on GLOBAL / STACK_GLOBAL
        end
        W-->>S: findings (offset, opcode, evidence)
    end
    S-->>CLI: ScanResult(format, findings)
    CLI-->>User: table or JSON; exit 1 if any finding >= --fail-on
```

How each format is handled:

| Format | How it is reached | What is analysed |
|---|---|---|
| Raw pickle (protocol 0-5) | `\x80` + protocol byte, or a protocol 0/1 probe | Every stream, back to back, up to `max_streams`. |
| PyTorch zip (1.6+) | Zip magic | Every `.pkl`/`.pickle` member (`data.pkl`, TorchScript `constants.pkl`) and every `.npy` member. Tensor data members are not pickles and are skipped. |
| PyTorch legacy | Tar magic, or concatenated pickles | Every tar member that starts with a pickle header; concatenated streams. |
| joblib | Plain pickle, or zlib / gzip / bz2 / xz / LZ4 magic | Decompressed stream; raw NumPy array data after each `NumpyArrayWrapper` is skipped by size, object arrays are scanned as nested pickles. LZ4 is reported as unsupported. |
| NumPy `.npy` / `.npz` | `\x93NUMPY` / zip | The header is parsed with `ast.literal_eval`; object (`|O`) arrays are scanned as pickles. |
| Keras 3 `.keras` | Zip with a Keras `config.json` | The configuration, and `*.h5` weight members for links to other files. |
| Keras `.h5`, HDF5 | HDF5 magic at offset 0 or behind a user block | `model_config` and `training_config` attributes, external links, external storage, virtual datasets. |
| GGUF | `GGUF` magic | Metadata; every `tokenizer.chat_template*` string as a Jinja syntax tree. |
| ONNX | Structure (no magic number) | Nodes, functions and tensors at any depth: operator domains and external data paths. |
| safetensors | Header length followed by `{` | The complete header; tensor data is never read. |
| Anything else | | `MS-FMT-001` (info). |

A file of unknown type is tried as every format without a magic number at offset 0, and
all matches are analysed. YARA rules run on every file that is not a container and on
the pickles, arrays and configurations inside containers.

## Components: MCP scanner (M3, M4)

Only two commands start a server, and only in the sandbox. Only `mcp audit --online` uses the network.

```mermaid
flowchart LR
    config[("client configuration")]
    source[("server source code")]
    capture[("capture<br/>tools, prompts, resources")]
    pins[("pins (SQLite)")]
    registries[["npm / PyPI / OSV"]]
    semgrep[["Semgrep (separate process)"]]
    subgraph docker["Docker sandbox, no network"]
        server["MCP server"]
        strace["strace"]
    end
    list["mcp list<br/>config_parse.py"]
    audit["mcp audit<br/>package_refs.py, package_rules.py"]
    src["mcp source<br/>static_source.py"]
    intro["mcp introspect<br/>introspect.py, sandbox.py"]
    check["mcp check<br/>description_rules.py, shadowing.py"]
    pin["mcp pin / verify<br/>pins.py"]
    monitor["mcp monitor<br/>monitor.py, behaviour.py"]

    config --> list
    config --> audit
    audit -. "--online" .-> registries
    source --> src --> semgrep
    source --> intro --> server
    intro --> capture
    capture --> check
    capture --> pin <--> pins
    source --> monitor --> server
    server --> strace --> monitor
```

## Data flow: GitHub Action

```mermaid
sequenceDiagram
    participant GH as Pull request
    participant B as base.sh
    participant S as scan.sh
    participant M as scan-changes
    participant CS as Code scanning
    GH->>B: merge commit, checked out with its parents
    B-->>S: target branch (first parent)
    S->>M: compare the working tree with it
    M->>M: models by content, MCP configurations by name
    M-->>S: SARIF, job summary, exit code
    S-->>GH: annotations
    S->>CS: SARIF
    S-->>GH: job fails if a finding reaches the severity
```

## Data flow: `mcp monitor`

```mermaid
sequenceDiagram
    actor User
    participant M as monitor.py
    participant D as Docker sandbox (strace + server)
    participant B as behaviour.py
    User->>M: modelsentry mcp monitor DIR -- COMMAND
    M->>D: run 1: start, list tools, stop
    D-->>M: tools (stdout), system calls (stderr)
    M->>D: run 2: start, call every tool with made-up arguments, stop
    D-->>M: answers (stdout), system calls (stderr)
    M->>B: both recordings
    B-->>User: findings, by phase (on start, when tools are called)
```

## Trust boundaries

```mermaid
flowchart TB
    subgraph trusted["Trusted: repository source (reviewed)"]
        src["modelsentry/ source"]
        lock["uv.lock (pinned deps)"]
    end
    subgraph generated["Generated data (treated as hostile)"]
        files["corpus artifacts"]
        labels["labels.csv"]
    end
    subgraph untrusted["Untrusted input"]
        models["third-party model files (M1, M2)"]
        mcp["MCP servers / configs (M3+)"]
    end
    tools[["external scanners (subprocesses)"]]
    src -- "writes bytes only" --> files
    src -- "writes" --> labels
    labels -- "parsed with bounds + path checks" --> src
    models -- "static parsing only, bounded; never loaded" --> src
    src -- "argv only, no shell, timeout" --> tools
    mcp -. "Docker sandbox, --network none" .-> src
```

Even though the corpus is generated by our own code, every consumer (tests excepted,
see ADR 0002) treats artifacts as hostile input, exactly as the scanners do.

## How the milestones built on each other

- **M1** (done) added `modelsentry/models/` and the `scan`, `evaluate`, `crosscheck`
  and `rules` commands; see [the milestone report](milestones/M1.md).
- **M2** (done) added the Keras, GGUF, ONNX and safetensors analyzers and YARA; see
  [the milestone report](milestones/M2.md).
- **M3** ([done](milestones/M3.md)) added the configuration parser behind `modelsentry mcp list`,
  the definition rules behind `modelsentry mcp check`,
  package checks behind `modelsentry mcp audit`,
  source code rules behind `modelsentry mcp source`,
  and the sandbox behind `modelsentry mcp introspect`.
- **M4** ([done](milestones/M4.md)) added pinning (`modelsentry mcp pin` and `mcp verify`)
  and behavioural checks in the sandbox (`modelsentry mcp monitor`). The test servers live in
  `corpus/mcp_servers/`.
- **M5** ([done](milestones/M5.md)) added SARIF, Markdown and CycloneDX reports, the policy
  file, `modelsentry scan-changes` and the GitHub Action.
- **M6** ([report](milestones/M6.md)) added the [research sweep](research-sweep.md) in `sweep/`.
