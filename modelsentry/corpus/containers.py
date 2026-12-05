"""Container formats that wrap pickle streams: PyTorch zip, joblib and NumPy ``.npy``.

The layouts were checked against the writers' source code:

* PyTorch zip: ``torch/serialization.py`` (``_save``, PyTorch ``main`` as of
  2026-12) writes ``<archive>/data.pkl`` (protocol 2, storages referenced through
  ``BINPERSID`` tuples ``("storage", <torch.XStorage>, key, location, numel)``),
  ``.format_version``, ``.storage_alignment``, ``byteorder`` and ``data/<key>`` storage
  blobs; the C++ writer adds ``version``. Tensors are rebuilt with
  ``torch._utils._rebuild_tensor_v2``.
* joblib 1.6.0: ``joblib/compressor.py`` writes plain zlib (prefix ``0x78``) or gzip
  (prefix ``0x1f 0x8b``) streams around the pickle.
* NumPy ``.npy`` format 1.0: ``numpy/lib/format.py``; object arrays store a pickle
  after the header, so ``numpy.load(allow_pickle=True)`` would execute it.

Every builder is deterministic: zip entries use a fixed timestamp and gzip a zero
``mtime``, so identical inputs always produce identical bytes.
"""

import gzip
import io
import struct
import zipfile
import zlib
from dataclasses import dataclass

from modelsentry.corpus.payloads import Payload
from modelsentry.corpus.pickle_asm import PickleAssembler

_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
_NPY_MAGIC = b"\x93NUMPY\x01\x00"
_NPY_ALIGN = 64
_ZLIB_LEVEL = 3  # joblib's default compression level.
_STORAGE_ITEM_SIZE = {"FloatStorage": 4, "LongStorage": 8, "HalfStorage": 2, "ByteStorage": 1}


@dataclass(frozen=True, slots=True)
class TensorSpec:
    """A tensor in a synthetic PyTorch state dict.

    Attributes:
        name: State-dict key, e.g. ``"encoder.weight"``.
        storage: Storage class in the ``torch`` module, e.g. ``"FloatStorage"``.
        shape: Tensor shape; ``()`` for a scalar.
    """

    name: str
    storage: str
    shape: tuple[int, ...]

    @property
    def numel(self) -> int:
        """Number of elements in the tensor."""
        count = 1
        for dim in self.shape:
            count *= dim
        return count

    @property
    def stride(self) -> tuple[int, ...]:
        """Contiguous (row-major) stride for :attr:`shape`."""
        strides: list[int] = []
        running = 1
        for dim in reversed(self.shape):
            strides.append(running)
            running *= dim
        return tuple(reversed(strides))

    @property
    def nbytes(self) -> int:
        """Size of the backing storage in bytes."""
        return self.numel * _STORAGE_ITEM_SIZE[self.storage]


def torch_state_dict_pickle(tensors: tuple[TensorSpec, ...], injected: Payload | None) -> bytes:
    """Assemble a protocol-2 ``data.pkl`` for an ``OrderedDict`` of tensors.

    Args:
        tensors: Tensors in the state dict; storage keys are their positions.
        injected: Optional payload added as an extra ``_metadata`` entry, the way
            malicious checkpoints hide a ``__reduce__`` among real tensors.

    Returns:
        The pickle bytes.
    """
    asm = PickleAssembler(2).global_("collections", "OrderedDict").value(()).reduce().mark()
    for key, tensor in enumerate(tensors):
        asm.str_(tensor.name)
        _rebuild_tensor(asm, tensor, str(key))
    if injected is not None:
        asm.str_("_metadata").global_(injected.module, injected.name)
        asm.value(injected.args).reduce()
    return asm.setitems().stop()


def _rebuild_tensor(asm: PickleAssembler, tensor: TensorSpec, key: str) -> None:
    """Emit ``_rebuild_tensor_v2(storage, 0, size, stride, False, OrderedDict())``."""
    asm.global_("torch._utils", "_rebuild_tensor_v2").mark()
    asm.mark().str_("storage").global_("torch", tensor.storage)
    asm.value((key, "cpu", tensor.numel)).tuple_from_mark().binpersid()
    asm.value(0).value(tensor.shape).value(tensor.stride).value(False)
    asm.global_("collections", "OrderedDict").value(()).reduce()
    asm.tuple_from_mark().reduce()


def torch_zip(data_pkl: bytes, tensors: tuple[TensorSpec, ...], archive: str = "archive") -> bytes:
    """Package ``data.pkl`` and zero-filled storages into a PyTorch zip checkpoint.

    Args:
        data_pkl: The pickle stream for ``<archive>/data.pkl``.
        tensors: Tensors whose storages are written as ``<archive>/data/<key>``.
        archive: Top-level directory name inside the zip.
    """
    entries: list[tuple[str, bytes]] = [
        (f"{archive}/data.pkl", data_pkl),
        (f"{archive}/.format_version", b"1"),
        (f"{archive}/.storage_alignment", b"64"),
        (f"{archive}/byteorder", b"little"),
    ]
    entries.extend(
        (f"{archive}/data/{key}", bytes(tensor.nbytes)) for key, tensor in enumerate(tensors)
    )
    entries.append((f"{archive}/version", b"3\n"))
    return deterministic_zip(entries)


def deterministic_zip(entries: list[tuple[str, bytes]]) -> bytes:
    """Write ``entries`` to an uncompressed zip with fixed timestamps.

    Args:
        entries: ``(name, data)`` pairs in archive order.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=_ZIP_EPOCH)
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def joblib_zlib(pickle_bytes: bytes) -> bytes:
    """Compress a pickle the way ``joblib.dump(..., compress=("zlib", 3))`` does."""
    return zlib.compress(pickle_bytes, _ZLIB_LEVEL)


def joblib_gzip(pickle_bytes: bytes) -> bytes:
    """Compress a pickle the way ``joblib.dump(..., compress="gzip")`` does."""
    return gzip.compress(pickle_bytes, compresslevel=_ZLIB_LEVEL, mtime=0)


def npy(descr: str, shape: tuple[int, ...], data: bytes, *, fortran_order: bool = False) -> bytes:
    r"""Write a NumPy ``.npy`` (format 1.0) file.

    Args:
        descr: NumPy dtype string, e.g. ``"<f4"``; ``"|O"`` marks an object array whose
            data section is a pickle stream.
        shape: Array shape.
        data: Raw array bytes, or the pickle stream for object arrays.
        fortran_order: Value of the header's ``fortran_order`` flag.

    Example:
        >>> npy("<f4", (1,), bytes(4))[:8]
        b'\x93NUMPY\x01\x00'
    """
    header = f"{{'descr': {descr!r}, 'fortran_order': {fortran_order}, 'shape': {shape!r}, }}"
    fixed = len(_NPY_MAGIC) + 2  # magic + version, then the uint16 header length.
    padding = -(fixed + len(header) + 1) % _NPY_ALIGN
    header_bytes = (header + " " * padding + "\n").encode("latin1")
    return _NPY_MAGIC + struct.pack("<H", len(header_bytes)) + header_bytes + data
