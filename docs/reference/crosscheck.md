

Produced on 2026-12-06 with picklescan 1.0.5, modelscan 0.8.8 and fickling 0.1.13
against the 90 pickle-format files of the generated corpus (see
[ADR 0005](../decisions/0005-external-crosscheck.md)). The tables below are the
command's output, unedited. To reproduce:

```bash
uv run modelsentry corpus build --out corpus/generated --force
export MODELSENTRY_PICKLESCAN_COMMAND='["uvx","picklescan==1.0.5"]'
export MODELSENTRY_MODELSCAN_COMMAND='["uvx","--python","3.12","modelscan==0.8.8"]'
export MODELSENTRY_FICKLING_COMMAND='["uvx","fickling==0.1.13"]'
uv run modelsentry crosscheck --corpus corpus/generated --output crosscheck.md
```

90 files. A tool *agrees* when it flags a file as malicious exactly when ModelSentry does (high or critical finding); errors and unsupported files count as disagreements.

## Agreement matrix

| Tool | Both flag | Both clear | Only ModelSentry flags | Only tool flags | Error / not scanned | Unavailable |
|---|---:|---:|---:|---:|---:|---:|
| picklescan | 52 | 28 | 2 | 0 | 8 | 0 |
| modelscan | 52 | 24 | 0 | 0 | 14 | 0 |
| fickling | 50 | 16 | 0 | 3 | 21 | 0 |

## Ground truth (labelled files)

| Scanner | Malicious flagged | Benign flagged |
|---|---:|---:|
| modelsentry | 56/56 | 0/34 |
| picklescan | 52/56 | 0/34 |
| modelscan | 52/56 | 0/34 |
| fickling | 50/56 | 3/34 |

## Disagreements

| File | Label | ModelSentry | Tool | Tool verdict | Tool detail |
|---|---|---|---|---|---|
| `malicious/torch-zip/MAL-PT-001_posix-system.pt` | malicious | malicious | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `malicious/torch-zip/MAL-PT-002_builtins-exec.pt` | malicious | malicious | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `malicious/joblib/MAL-JOB-001_zlib-posix-system.joblib` | malicious | malicious | picklescan | clean | no dangerous globals |
| `malicious/joblib/MAL-JOB-001_zlib-posix-system.joblib` | malicious | malicious | modelscan | not-scanned | no supported files |
| `malicious/joblib/MAL-JOB-001_zlib-posix-system.joblib` | malicious | malicious | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `malicious/joblib/MAL-JOB-002_gzip-subprocess-popen.joblib` | malicious | malicious | picklescan | clean | no dangerous globals |
| `malicious/joblib/MAL-JOB-002_gzip-subprocess-popen.joblib` | malicious | malicious | modelscan | not-scanned | no supported files |
| `malicious/joblib/MAL-JOB-002_gzip-subprocess-popen.joblib` | malicious | malicious | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `malicious/numpy/MAL-NPY-001_object-os-system.npy` | malicious | malicious | picklescan | error | Unhandled exception |
| `malicious/numpy/MAL-NPY-001_object-os-system.npy` | malicious | malicious | modelscan | not-scanned | no supported files |
| `malicious/numpy/MAL-NPY-001_object-os-system.npy` | malicious | malicious | fickling | error | no JSON report (exit 1): no output |
| `malicious/numpy/MAL-NPY-002_object-builtins-exec.npy` | malicious | malicious | picklescan | error | Unhandled exception |
| `malicious/numpy/MAL-NPY-002_object-builtins-exec.npy` | malicious | malicious | modelscan | not-scanned | no supported files |
| `malicious/numpy/MAL-NPY-002_object-builtins-exec.npy` | malicious | malicious | fickling | error | no JSON report (exit 1): no output |
| `benign/pickle/BEN-PKL-001_flat-dict-p0.pkl` | benign | clean | fickling | error | no JSON report (exit 1): Traceback (most recent call last): |
| `benign/pickle/BEN-PKL-015_ordered-dict-p2.pkl` | benign | clean | fickling | malicious | LIKELY_UNSAFE |
| `benign/pickle/BEN-PKL-016_ordered-dict-p4.pkl` | benign | clean | fickling | malicious | LIKELY_UNSAFE |
| `benign/pickle/BEN-PKL-019_sets-p2.pkl` | benign | clean | fickling | malicious | LIKELY_UNSAFE |
| `benign/torch-zip/BEN-PT-001_linear.pt` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/torch-zip/BEN-PT-002_embedding.pt` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/torch-zip/BEN-PT-003_counters.pt` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/torch-zip/BEN-PT-004_two-layer.pt` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/joblib/BEN-JOB-001_zlib-flat-dict-p4.joblib` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/joblib/BEN-JOB-001_zlib-flat-dict-p4.joblib` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/joblib/BEN-JOB-002_gzip-nested-config-p4.joblib` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/joblib/BEN-JOB-002_gzip-nested-config-p4.joblib` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/joblib/BEN-JOB-003_zlib-vocab-map-p2.joblib` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/joblib/BEN-JOB-003_zlib-vocab-map-p2.joblib` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/joblib/BEN-JOB-004_gzip-weights-floats-p2.joblib` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/joblib/BEN-JOB-004_gzip-weights-floats-p2.joblib` | benign | clean | fickling | error | no JSON report (exit 2): Fickling failed to parse this pickle file. Error: No pickle files detected |
| `benign/numpy/BEN-NPY-001_float32-vector.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-001_float32-vector.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-001_float32-vector.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |
| `benign/numpy/BEN-NPY-002_float64-matrix.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-002_float64-matrix.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-002_float64-matrix.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |
| `benign/numpy/BEN-NPY-003_int64-vector.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-003_int64-vector.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-003_int64-vector.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |
| `benign/numpy/BEN-NPY-004_uint8-bytes.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-004_uint8-bytes.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-004_uint8-bytes.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |
| `benign/numpy/BEN-NPY-005_bool-mask.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-005_bool-mask.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-005_bool-mask.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |
| `benign/numpy/BEN-NPY-006_float32-fortran.npy` | benign | clean | picklescan | error | Unhandled exception |
| `benign/numpy/BEN-NPY-006_float32-fortran.npy` | benign | clean | modelscan | not-scanned | no supported files |
| `benign/numpy/BEN-NPY-006_float32-fortran.npy` | benign | clean | fickling | error | no JSON report (exit 1): no output |

## Reading the disagreements

- **picklescan** misses both compressed joblib samples (it does not decompress them)
  and raises an exception on every `.npy` file.
- **modelscan** reports "no supported files" for compressed joblib and `.npy`.
- **fickling** cannot open PyTorch zip archives or compressed joblib from the
  command line, crashes on the protocol 0 benign pickle and flags three benign
  pickles that use `collections.OrderedDict` or `set` (`LIKELY_UNSAFE`).
- No tool flagged a malicious file that ModelSentry missed.
