#!/usr/bin/env python3
"""shellcrypter — shellcode payload encryptor (library + CLI).

Encrypts raw shellcode (optionally preceded by an assembled assembly-language
prologue), obfuscates the ciphertext, and emits the result as a C header, a
Python module, or raw bytes.

Algorithms: repeating-key XOR (obfuscation-grade, not cryptographically
secure) and AES-256-CBC (raw, no padding). Obfuscation (UUID packing)
applies to C output only.

Pipeline:
    shellcode.bin [+] prologue -> pad with executable tail -> encrypt
    -> obfuscate (C only) -> emit
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import cycle
from math import lcm
from pathlib import Path

BYTES_PER_LINE = 16

ALGORITHMS = ("xor", "aes256")
MODES = ("c", "python", "raw")
# Encoding name -> block size in bytes; drives pre-encryption alignment.
# Future rows are one-line additions: "ipv4": 4, "ipv6": 16, "mac": 6.
OBFUSCATIONS = {"uuid": 16}

ALGORITHM_LABELS = {
    "xor": "xor (repeating-key)",
    "aes256": "aes-256-cbc",
}

TOOLCHAIN_HINT = (
    "x86_64-w64-mingw32ucrt-as/objcopy not on PATH. "
    "Install the mingw-w64 binutils for the ucrt target "
    "(Fedora: ucrt64-binutils, Debian 13+/Ubuntu: binutils-mingw-w64-x86-64)."
)

UUID_STRING_RE = (
    r'"([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})"'
)

# ------------------------------------------------------------------ validation

def validate_input_path(path_str: str | Path) -> Path:
    """Validates that the input path exists, is a regular file, and is non-empty.

    Args:
        path_str: The file path to the input file.

    Returns:
        Path: A Path object for the input file.

    Raises:
        ValueError: If the input file does not exist, is not a file, or is empty.
    """
    path = Path(path_str)
    if not path.exists():
        raise ValueError(f"Input file does not exist: '{path_str}'")
    if not path.is_file():
        raise ValueError(f"Input path is not a file: '{path_str}'")
    if path.stat().st_size == 0:
        raise ValueError(f"Input file is empty (0 bytes): '{path_str}'")
    return path


def validate_output_path(path_str: str | Path) -> Path:
    """Validates that the output path is suitable for writing.

    Args:
        path_str: The file path to the output file.

    Returns:
        Path: A Path object for the output file.

    Raises:
        ValueError: If the output path is a directory or its parent is missing.
    """
    path = Path(path_str)
    if path.exists() and path.is_dir():
        raise ValueError(f"Output path is a directory, not a file: '{path_str}'")
    if not path.parent.exists():
        raise ValueError(f"Output directory does not exist: '{path.parent}'")
    return path


# ------------------------------------------------------------------ algorithms

def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """Repeating-key XOR over one in-memory buffer.

    The key cycles across the whole payload, so the stream does not restart
    at any internal boundary. Handles single-byte keys, repeating multi-byte
    keys and equal-length keys.

    Args:
        data: The plaintext payload.
        key: The XOR key; must be non-empty.

    Returns:
        bytes: The encrypted payload.

    Raises:
        ValueError: If the key is empty.
    """
    if not key:
        raise ValueError("XOR key must be non-empty")
    return bytes(byte ^ key_byte for byte, key_byte in zip(data, cycle(key)))


def aes256_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC encrypt, raw — no padding.

    ``data`` MUST already be a 16-byte multiple (guaranteed by
    ``build_payload``'s executable tail).

    Args:
        data: The plaintext payload; len(data) % 16 == 0.
        key: The 32-byte AES-256 key.
        iv: The 16-byte initialization vector.

    Returns:
        bytes: Ciphertext, same length as data.
    """
    from Crypto.Cipher import AES  # lazy: xor-only users need no pycryptodome

    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)


def generate_key(nbytes: int = 32) -> bytes:
    """Generates cryptographically random key material (per-build).

    Fresh key material is minted on every run; keys are never reused across
    builds and never logged or embedded in a build manifest.

    Args:
        nbytes: Key length in bytes (default 32, AES-256).

    Returns:
        bytes: The generated key.
    """
    return secrets.token_bytes(nbytes)


def _xor_split(key: bytes) -> tuple[bytes, bytes]:
    """Splits a key into two XOR halves for the split-baked header layout.

    The second half is emitted pre-masked: ``key_rdata = k2 ^ k1``. The loader
    recombines with ``full_key = key_text + (key_text ^ key_rdata)``, so neither
    header array alone reveals key material.

    Args:
        key: The full key; must be non-empty and even-length.

    Returns:
        tuple[bytes, bytes]: (key_text, key_rdata), each len(key) // 2 bytes long.

    Raises:
        ValueError: If the key is empty or has odd length.
    """
    if not key or len(key) % 2 != 0:
        raise ValueError("Key must be non-empty and even-length")
    half = len(key) // 2
    first, second = key[:half], key[half:]
    masked = bytes(x ^ y for x, y in zip(first, second))
    return first, masked


# ----------------------------------------------------------------- obfuscation

def _pack_uuid(block: bytes) -> str:
    """Packs one 16-byte block as a UUID string (devkit byte order, uppercase).

    Groups: b3b2b1b0 | b5b4 | b7b6 | b8b9 | b10..b15 — exactly what
    GenerateUUid emits and UuidFromStringA parses back.
    """
    return (
        f"{block[3]:02X}{block[2]:02X}{block[1]:02X}{block[0]:02X}-"
        f"{block[5]:02X}{block[4]:02X}-"
        f"{block[7]:02X}{block[6]:02X}-"
        f"{block[8]:02X}{block[9]:02X}-"
        + block[10:16].hex().upper()
    )


def _unpack_uuid(uuid: str) -> bytes:
    """Inverse of pack_uuid."""
    raw = uuid.replace("-", "")
    block = bytes.fromhex(raw)
    return bytes([block[3], block[2], block[1], block[0],
                  block[5], block[4], block[7], block[6],
                  block[8], block[9]]) + block[10:16]


def pack_uuid_blocks(ciphertext: bytes) -> tuple[list[str], int]:
    """Packs 16-byte ciphertext blocks as UUID strings — no padding.

    The ciphertext is already a 16-byte multiple: build_payload pre-aligned
    the plaintext with the executable tail before encryption.

    Returns:
        (uuids, uuid_count) with uuid_count == len(ciphertext) // 16.

    Raises:
        ValueError: If the ciphertext is not a 16-byte multiple.
    """
    if len(ciphertext) % 16:
        raise ValueError(
            "uuid obfuscation needs a 16-byte-multiple ciphertext "
            f"(got {len(ciphertext)} bytes; aes256 ciphertext always "
            "qualifies, or use a 16-aligned xor payload)")
    uuids = [_pack_uuid(ciphertext[j:j + 16]) for j in range(0, len(ciphertext), 16)]
    return uuids, len(uuids)


# -------------------------------------------------------------------- prologue

def _assemble_source(source: str) -> bytes:
    """Assembles x64 .S source text into raw binary via the mingw ucrt toolchain.

    Both the assembler and objcopy run inside a temporary directory; no
    artifact outside it is ever created or read back.

    Args:
        source: The assembly source text (Intel syntax, x86-64).

    Returns:
        bytes: The assembled flat binary.

    Raises:
        ValueError: If the toolchain is missing (with install hint) or a tool
            exits non-zero.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        (tmpdir / "sc_prologue.S").write_text(source)
        for argv in (
            ["x86_64-w64-mingw32ucrt-as", "sc_prologue.S", "-o", "sc_prologue.o"],
            ["x86_64-w64-mingw32ucrt-objcopy", "-O", "binary",
             "sc_prologue.o", "sc_prologue.bin"],
        ):
            try:
                proc = subprocess.run(argv, cwd=tmpdir, capture_output=True)
            except FileNotFoundError:
                raise ValueError(TOOLCHAIN_HINT) from None
            if proc.returncode != 0:
                stderr = proc.stderr.decode(errors="replace").strip()
                raise ValueError(
                    f"{argv[0]} exited with status {proc.returncode}: {stderr}")
        return (tmpdir / "sc_prologue.bin").read_bytes()


def _load_prologue(prologue: Path | None) -> bytes:
    """Loads prologue bytes from Path or None.

    Content-based heuristic for Path inputs: a file containing a NUL byte or
    failing UTF-8 decode is an assembled binary stub and is used as-is;
    anything else is .S text and is assembled.

    Args:
        prologue: None (empty stub), or Path to a .S text file or assembled
            .bin stub.

    Returns:
        bytes: The prologue stub bytes; b"" for None.

    Raises:
        ValueError: If the stub is empty, the file is unreadable/empty, the
            assembly fails, or prologue is a str.
    """
    if prologue is None:
        return b""
    if isinstance(prologue, str):
        raise ValueError(
            "prologue must be None or a Path (.S text file or assembled .bin); "
            "got str")
    if isinstance(prologue, Path):
        try:
            raw = prologue.read_bytes()
        except OSError as exc:
            raise ValueError(f"Prologue file could not be read: {exc}") from None
        if not raw:
            raise ValueError(f"Prologue file is empty (0 bytes): '{prologue}'")
        if b"\x00" in raw:
            data = raw  # binary stub, use as-is
        else:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                data = raw  # non-UTF-8 binary stub
            else:
                data = _assemble_source(text)
    else:
        raise ValueError(
            "prologue must be None or a Path (.S text file or assembled .bin); "
            f"got {type(prologue).__name__}")
    if not data:
        raise ValueError("Assembled prologue stub is empty")
    return data


# -------------------------------------------------------------------- pipeline

def _shellcode_tail(blob_len: int, align: int) -> bytes:
    """Executable tail: NOP sled + ``ret`` (0xC3), always at least the ret.

    Sits INSIDE the encrypted blob: the C-side decrypt (flags=0, no
    BCRYPT_BLOCK_PADDING) yields exactly this blob — no PKCS#7 anywhere.
    A shellcode that runs past its end slides the NOPs into a clean thread
    return. Total blob length becomes blob_len + n + 1 ≡ 0 (mod align).
    """
    n = (align - (blob_len + 1) % align) % align
    return b"\x90" * n + b"\xc3"


_ENCRYPT_DISPATCH = {
    "xor": lambda data, key, iv: xor_encrypt(data, key),
    "aes256": aes256_cbc_encrypt,
}

_OBFUSCATE_DISPATCH = {
    "uuid": pack_uuid_blocks,
}


@dataclass
class PayloadResult:
    """Everything one build produced; input to every emitter and to _verify_header."""
    input_name: str
    input_sha256: str
    algorithm: str
    obfuscate: str | None
    prologue: bytes
    plaintext: bytes         # prologue + shellcode + executable tail (exact, pre-encryption)
    shellcode_len: int       # original shellcode length (excludes prologue and tail)
    ciphertext: bytes         # exact
    key: bytes                # full key, minted per build; both algorithms
    key_text: bytes           # aes256 first half; b"" for xor
    key_rdata: bytes          # aes256 second half, pre-masked k2 ^ k1; b"" for xor
    iv: bytes                 # aes256 IV; b"" for xor
    uuids: list[str]          # packed UUID strings; empty when obfuscate is None
    uuid_count: int

    @property
    def prologue_len(self) -> int:
        return len(self.prologue)


def build_payload(shellcode: Path, algorithm: str,
                  prologue: Path | None = None,
                  obfuscate: str | None = None) -> PayloadResult:
    """Encrypts (and optionally obfuscates) one shellcode payload.

    Validates the input, loads the prologue (prepended before encryption),
    appends the executable tail, encrypts with the selected algorithm, and
    applies obfuscation when asked. The key is ALWAYS minted per build via
    generate_key(32) — never accepted as an input.

    ``plaintext = prologue + shellcode + executable tail`` (NOP sled + ret).
    Alignment is unconditional: the plaintext is padded to
    ``L = lcm(16, OBFUSCATIONS[obfuscate])`` (16 minimum) BEFORE encryption —
    no PKCS#7 anywhere; the tail IS the padding and is safe to execute.

    Args:
        shellcode: Path to the raw shellcode file (must exist, be a file, be non-empty).
        algorithm: One of ALGORITHMS; no default — always explicit.
        prologue: None or Path to a .S text / assembled .bin file.
        obfuscate: None or one of OBFUSCATIONS.

    Returns:
        PayloadResult: The full build result.

    Raises:
        ValueError: On any invalid input, algorithm, obfuscation, or prologue.
    """
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unknown algorithm '{algorithm}' (choose from {', '.join(ALGORITHMS)})")
    if obfuscate is not None and obfuscate not in OBFUSCATIONS:
        raise ValueError(f"Unknown obfuscation '{obfuscate}' (choose from {', '.join(OBFUSCATIONS)})")
    shellcode = validate_input_path(shellcode)
    shellcode_bytes = shellcode.read_bytes()
    shellcode_len = len(shellcode_bytes)

    prologue_bytes = _load_prologue(prologue)
    align = lcm(16, OBFUSCATIONS[obfuscate]) if obfuscate is not None else 16
    blob = prologue_bytes + shellcode_bytes
    blob += _shellcode_tail(len(blob), align)
    plaintext = blob

    key = generate_key(32)
    if algorithm == "xor":
        ciphertext = _ENCRYPT_DISPATCH[algorithm](plaintext, key, b"")
        key_text = key_rdata = iv = b""
    else:  # aes256
        iv = generate_key(16)
        ciphertext = _ENCRYPT_DISPATCH[algorithm](plaintext, key, iv)
        key_text, key_rdata = _xor_split(key)

    uuids: list[str] = []
    uuid_count = 0
    if obfuscate is not None:
        uuids, uuid_count = _OBFUSCATE_DISPATCH[obfuscate](ciphertext)

    return PayloadResult(
        input_name=shellcode.name,
        input_sha256=hashlib.sha256(shellcode_bytes).hexdigest(),
        algorithm=algorithm,
        obfuscate=obfuscate,
        prologue=prologue_bytes,
        plaintext=plaintext,
        shellcode_len=shellcode_len,
        ciphertext=ciphertext,
        key=key,
        key_text=key_text,
        key_rdata=key_rdata,
        iv=iv,
        uuids=uuids,
        uuid_count=uuid_count,
    )


# -------------------------------------------------------------------- emitters

def _format_c_array(name: str, data: bytes | bytearray, decl: str = "unsigned char",
                   attr: str = "") -> str:
    """Formats a C byte array: 16 hex bytes per line, 0x%02X, comma-separated,
    plus the #define NAME_LEN line. decl = full C type prefix; attr = declarator
    suffix for section placement (e.g. ' __attribute__((section(".text")))')."""
    lines = [f"{decl} {name}[]{attr} = {{"]
    for i in range(0, len(data), BYTES_PER_LINE):
        hex_line = ", ".join(f"0x{byte:02X}" for byte in data[i:i + BYTES_PER_LINE])
        lines.append(f"    {hex_line},")
    lines.append("};\n")
    lines.append(f"#define {name.upper()}_LEN {len(data)}\n")
    return "\n".join(lines)


def _c_comment(result: PayloadResult) -> list[str]:
    """Comment block stating algorithm and encoding; aes headers end with the
    completed key-halves NOTE, xor headers close the comment inline."""
    obf = result.obfuscate if result.obfuscate else "none"
    lines = [
        "/* Generated by shellcrypter.",
        f"   Build timestamp: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"   Input: {result.input_name} sha256={result.input_sha256}",
        f"   Algorithm: {ALGORITHM_LABELS[result.algorithm]}",
    ]
    if result.algorithm == "aes256":
        lines.append(f"   Obfuscation: {obf}")
        lines.append(
            "   Key halves recombine as key_text + (key_text ^ key_rdata). "
            "Do not edit by hand. */")
    else:
        lines.append(f"   Obfuscation: {obf} */")
    return lines


def emit_c_header(result: PayloadResult) -> str:
    """Emits the C header for a PayloadResult (all four shapes: aes/xor x uuid/none).

    Line 1 is hardcoded: ``/* Generated by shellcrypter.``"""
    chunks: list[str] = [
        "\n".join(_c_comment(result)),
        "",
        f"#define SC_SHELLCODE_LEN {result.shellcode_len}",
        "",
    ]

    if result.obfuscate == "uuid":
        chunks.append(f"#define SC_UUID_COUNT {result.uuid_count}")
        chunks.append("")
        rows = []
        packed = result.uuids
        for i in range(0, len(packed), 2):
            row = packed[i:i + 2]
            rows.append("\t" + ", ".join(f'"{u}"' for u in row) + ",")
        rows[-1] = rows[-1].rstrip(",")
        chunks.append("const char* const sc_uuid[SC_UUID_COUNT] = {\n"
                      + "\n".join(rows) + "\n};")
        chunks.append("")
        if result.algorithm == "xor":
            chunks.append(f"#define SC_PAYLOAD_LEN {len(result.ciphertext)}")
            chunks.append("")
    else:
        chunks.append(_format_c_array("sc_payload", result.ciphertext,
                                     decl="const unsigned char"))

    if result.algorithm == "aes256":
        chunks.append(_format_c_array("key_text", result.key_text, decl="const unsigned char",
                                     attr=' __attribute__((section(".text")))'))
        chunks.append(_format_c_array("key_rdata", result.key_rdata, decl="const unsigned char"))
        chunks.append(_format_c_array("sc_iv", result.iv))
    else:
        chunks.append(_format_c_array("sc_key", result.key))

    if result.prologue:
        chunks.append(f"#define SC_PROLOGUE_LEN {len(result.prologue)}")

    return "\n".join(chunks) + "\n"


def emit_python_module(result: PayloadResult) -> str:
    """Emits a Python module with byte arrays (obfuscation never applies here)."""
    lines = [
        "# Generated by shellcrypter.",
        f"# Build timestamp: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"# Input: {result.input_name} sha256={result.input_sha256}",
        f"# Algorithm: {ALGORITHM_LABELS[result.algorithm]}",
        "# Obfuscation: none (byte arrays)",
    ]
    if result.algorithm == "aes256":
        arrays = [("KEY_TEXT", result.key_text), ("KEY_RDATA", result.key_rdata),
                  ("SC_IV", result.iv)]
    else:
        arrays = [("SC_KEY", result.key)]
    arrays.append(("SC_PAYLOAD", result.ciphertext))
    declarations = []
    for name, data in arrays:
        declaration = [f"{name} = bytes("]
        for i in range(0, len(data), BYTES_PER_LINE):
            literal = "".join(f"\\x{byte:02x}" for byte in data[i:i + BYTES_PER_LINE])
            suffix = "  # 16 bytes per line" if i == 0 else ""
            declaration.append(f'    b"{literal}"{suffix}')
        declaration.append(")")
        declaration.append("")
        declaration.append(f"{name}_LEN = {len(data)}")
        declarations.append("\n".join(declaration))
    if result.prologue:
        declarations.append(f"SC_PROLOGUE_LEN = {len(result.prologue)}")
    declarations.append(f"SC_SHELLCODE_LEN = {result.shellcode_len}")
    return "\n".join(lines) + "\n\n" + "\n\n".join(declarations) + "\n"


def emit_raw(result: PayloadResult) -> bytes:
    """The ciphertext bytes exactly (prologue already inside); no key material.

    Key/algorithm metadata rides in the plaintext ``.meta`` sidecar written by
    ``emit_payload`` (see ``_emit_raw_meta``).
    """
    return result.ciphertext


def _emit_raw_meta(result: PayloadResult) -> str:
    """Plaintext sidecar for raw mode: key/algorithm metadata as C + Python
    literals (aes256 carries the FULL key, not the halves)."""
    key_lit = "".join(f"\\x{byte:02x}" for byte in result.key)
    lines = [
        "# Generated by shellcrypter.",
        f"# Build timestamp: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"# Input: {result.input_name} sha256={result.input_sha256}",
        f"# Algorithm: {ALGORITHM_LABELS[result.algorithm]}",
        "# Encryption key:",
        f'# C: const char* key = "{key_lit}";',
        f'# Python: bytearray(b"{key_lit}")',
    ]
    if result.algorithm == "aes256":
        iv_lit = "".join(f"\\x{byte:02x}" for byte in result.iv)
        lines += [
            "# Encryption IV:",
            f'# C: const char* iv = "{iv_lit}";',
            f'# Python: bytearray(b"{iv_lit}")',
        ]
    lines.append(f"# SC_SHELLCODE_LEN: {result.shellcode_len}")
    if result.prologue:
        lines.append(f"# SC_PROLOGUE_LEN: {len(result.prologue)}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ verify

def _read_array(header_text: str, name: str) -> bytes:
    """Parses one unsigned char NAME[] = {...} array out of an emitted header."""
    m = re.search(rf"(?:const )?unsigned char {name}\[\][^=]*= \{{(.*?)\}};",
                  header_text, re.S)
    if not m:
        raise ValueError(f"missing array {name} in header")
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1)))


def _aes_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    from Crypto.Cipher import AES  # lazy

    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


def _verify_header(header_text: str, result: PayloadResult) -> None:
    """Parse-based roundtrip check of an emitted C header against a PayloadResult.

    Recombines the key FROM THE EMITTED HALVES (aes) or reads sc_key (xor),
    decrypts (raw CBC — no PKCS#7 anywhere) and compares against the original
    shellcode. The decrypted blob = prologue + shellcode + tail.

    Raises:
        ValueError: On any count/length/array mismatch or decryption mismatch.
    """
    shellcode = result.plaintext[
        len(result.prologue):len(result.prologue) + result.shellcode_len]

    m_sl = re.search(r"#define SC_SHELLCODE_LEN (\d+)", header_text)
    if not m_sl or int(m_sl.group(1)) != result.shellcode_len:
        raise ValueError("SC_SHELLCODE_LEN mismatch against built payload")

    if result.obfuscate == "uuid":
        uuids = re.findall(UUID_STRING_RE, header_text)
        m = re.search(r"#define SC_UUID_COUNT (\d+)", header_text)
        if not m:
            raise ValueError("missing #define SC_UUID_COUNT in header")
        expected = int(m.group(1))
        if len(uuids) != expected:
            raise ValueError("UUID count mismatch between strings and SC_UUID_COUNT")
        if expected != result.uuid_count:
            raise ValueError("SC_UUID_COUNT mismatch against built payload")
        ciphertext = b"".join(_unpack_uuid(u) for u in uuids)
        if result.algorithm == "xor":
            m_len = re.search(r"#define SC_PAYLOAD_LEN (\d+)", header_text)
            if not m_len or int(m_len.group(1)) != len(result.ciphertext):
                raise ValueError("SC_PAYLOAD_LEN mismatch against exact ciphertext length")
        elif re.search(r"#define SC_PAYLOAD_LEN ", header_text):
            raise ValueError("unexpected #define SC_PAYLOAD_LEN in aes+uuid header")
    else:
        ciphertext = _read_array(header_text, "sc_payload")
        m_len = re.search(r"#define SC_PAYLOAD_LEN (\d+)", header_text)
        if not m_len or int(m_len.group(1)) != len(result.ciphertext):
            raise ValueError("SC_PAYLOAD_LEN mismatch against ciphertext length")

    m_pl = re.search(r"#define SC_PROLOGUE_LEN (\d+)", header_text)
    if result.prologue:
        if not m_pl or int(m_pl.group(1)) != len(result.prologue):
            raise ValueError("SC_PROLOGUE_LEN mismatch against assembled stub")
    elif m_pl:
        raise ValueError("SC_PROLOGUE_LEN emitted without a prologue")

    if result.algorithm == "aes256":
        key_text = _read_array(header_text, "key_text")
        key_rdata = _read_array(header_text, "key_rdata")
        iv = _read_array(header_text, "sc_iv")
        key = key_text + bytes(a ^ b for a, b in zip(key_text, key_rdata))
        plain = _aes_decrypt(ciphertext, key, iv)
    else:
        sc_key = _read_array(header_text, "sc_key")
        plain = xor_encrypt(ciphertext, sc_key)

    end = len(result.prologue) + result.shellcode_len
    if plain[len(result.prologue):end] != shellcode:
        raise ValueError("roundtrip mismatch: decrypted payload differs from original input")


# --------------------------------------------------------------- orchestration

def emit_payload(shellcode: Path, mode: str, out_path: Path, algorithm: str,
                 prologue: Path | None = None,
                 obfuscate: str | None = None) -> PayloadResult:
    """One-call pipeline: build -> emit -> (C mode) verify -> atomic write.

    C mode goes through a temp file and parse-based verification; on verify
    failure the temp file is unlinked and nothing is written. Python mode is
    written directly. Raw mode writes the ciphertext to ``out_path`` and a
    plaintext ``.meta`` sidecar (key/algorithm metadata) next to it. The
    module is silent — callers own logging.

    Args:
        shellcode: Path to the raw shellcode file.
        mode: One of 'c', 'python', 'raw'.
        out_path: Destination file path (must differ from the shellcode path).
        algorithm: One of ALGORITHMS.
        prologue: See build_payload (Path or None).
        obfuscate: One of OBFUSCATIONS; C mode only.

    Returns:
        PayloadResult: The full build result.

    Raises:
        ValueError: On invalid mode/obfuscation combination, identical input and
            output paths, or any build/emission/verification failure.
    """
    if mode not in MODES:
        raise ValueError(f"Unknown mode '{mode}' (choose from {', '.join(MODES)}")
    if obfuscate is not None and mode != "c":
        raise ValueError("obfuscation applies to C mode only")
    shellcode = Path(shellcode)
    out_path = validate_output_path(out_path)
    if shellcode.resolve() == out_path.resolve():
        raise ValueError("Input and output paths cannot be the same file.")

    result = build_payload(shellcode, algorithm, prologue=prologue,
                           obfuscate=obfuscate)

    if mode == "c":
        header_text = emit_c_header(result)
        tmp = out_path.with_name(out_path.name + ".tmp")
        tmp.write_text(header_text)
        try:
            _verify_header(header_text, result)
        except ValueError:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, out_path)
    elif mode == "python":
        out_path.write_text(emit_python_module(result))
    else:
        out_path.write_bytes(emit_raw(result))
        out_path.with_name(out_path.name + ".meta").write_text(_emit_raw_meta(result))
    return result


# ------------------------------------------------------------------------ CLI

def _arg_input_path(path_str: str) -> Path:
    try:
        return validate_input_path(path_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _arg_output_path(path_str: str) -> Path:
    try:
        return validate_output_path(path_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def setup_argparse() -> argparse.Namespace:
    """Parses and validates command-line arguments.

    Returns:
        argparse.Namespace: An object storing all the commandline arguments
    """
    parser = argparse.ArgumentParser(description=(
        "Encrypts a shellcode file (optionally behind an assembled .S prologue) "
        "with repeating-key XOR or AES-256-CBC, optionally packing the ciphertext "
        "as UUID strings (C mode only), and writes the result as a C header, a "
        "Python module or raw bytes."
        )
    )

    parser.add_argument(
        "-i",
        "--input",
        type=_arg_input_path,
        required=True,
        metavar="FILE",
        help="Input file path containing raw shellcode",
    )

    parser.add_argument(
        "-p",
        "--prologue",
        type=Path,
        default=None,
        metavar="FILE",
        help="Optional prologue: .bin binary file or .S assembly language "
             "source file. Prepended to shellcode.",
    )

    parser.add_argument(
        "-o",
        "--output",
        type=_arg_output_path,
        required=True,
        metavar="FILE",
        help="Output file path to store the encrypted shellcode",
    )

    parser.add_argument(
        "-m",
        "--mode",
        choices=list(MODES),
        required=True,
        help="Output mode (c header, python module or raw bytes)",
    )

    parser.add_argument(
        "--algorithm",
        choices=list(ALGORITHMS),
        required=True,
        help="Encryption algorithm: xor (repeating-key) or aes256 "
             "(aes-256-cbc); keys are generated per build",
    )

    parser.add_argument(
        "--obfuscate",
        choices=list(OBFUSCATIONS),
        default=None,
        metavar="ENCODING",
        help="Ciphertext obfuscation (default: none; only valid with "
             "--mode c). Available: "
             + ", ".join(f"{name} ({size}-byte blocks)"
                         for name, size in OBFUSCATIONS.items()),
    )

    args = parser.parse_args()

    # Prevent accidentally truncating the input file by using it as output.
    if args.input.resolve() == Path(args.output).resolve():
        parser.error("Input and output paths cannot be the same file.")

    return args


def main():
    """Reads the input shellcode and emits the encrypted payload in the selected mode."""
    args = setup_argparse()

    try:
        result = emit_payload(
            args.input,
            mode=args.mode,
            out_path=args.output,
            algorithm=args.algorithm,
            prologue=args.prologue,
            obfuscate=args.obfuscate,
        )
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        raise SystemExit(1)


__all__ = [
    "PayloadResult",
    "build_payload",
    "emit_payload",
    "emit_c_header",
    "emit_python_module",
    "emit_raw",
    "generate_key",
    "xor_encrypt",
    "aes256_cbc_encrypt",
    "MODES",
    "ALGORITHMS",
    "OBFUSCATIONS",
]

if __name__ == '__main__':
    main()
