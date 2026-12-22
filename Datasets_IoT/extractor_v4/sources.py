"""Lectores de pcap clasico y pcapng, en flujo continuo (archivo, tuberia o stdin).

Cada paquete se entrega como ``(ts_us, linktype, buf, wire_len)``:

- ``ts_us``: marca de tiempo en microsegundos enteros desde la epoca Unix.
- ``linktype``: tipo de enlace (LINKTYPE_*) de la interfaz del paquete.
- ``buf``: bytes capturados (puede ser menos que ``wire_len`` si hubo snaplen).
- ``wire_len``: longitud original en el cable.

El lector no carga el archivo en memoria, tolera un final truncado (lo cuenta en
``stats`` y termina sin error) y nunca abre la entrada para escritura.
"""
from __future__ import annotations

import hashlib
import io
import struct
from typing import BinaryIO, Callable, Iterator

CHUNK = 1 << 20

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1),      # microsegundos, little endian
    b"\xa1\xb2\xc3\xd4": (">", 1),
    b"\x4d\x3c\xb2\xa1": ("<", 1000),   # nanosegundos
    b"\xa1\xb2\x3c\x4d": (">", 1000),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class CaptureFormatError(ValueError):
    pass


class PacketReader:
    """Iterador de paquetes sobre un objeto binario legible (archivo o tuberia)."""

    def __init__(self, fileobj: BinaryIO, hasher=None, max_packets: int | None = None):
        # read1 devuelve lo disponible sin esperar a llenar el bloque: en una
        # tuberia en vivo eso evita retener paquetes ya recibidos.
        read1 = getattr(fileobj, "read1", None)
        self._read: Callable[[int], bytes] = read1 if read1 is not None else fileobj.read
        self._hasher = hasher
        self.max_packets = max_packets
        # Se invoca justo antes de cada lectura que puede bloquear (modo en vivo:
        # permite entregar lo ya troceado antes de esperar mas datos).
        self.before_read: Callable[[], None] | None = None
        self.stats = {
            "format": None,
            "packets_read": 0,
            "bytes_read": 0,
            "truncated_tail_bytes": 0,
            "blocks_skipped": 0,
            "packets_without_timestamp": 0,
            "linktypes": {},
            "hit_max_packets": False,
        }

    # -- utilidades de bufer -------------------------------------------------
    def _fill(self, buf: bytes, pos: int, need: int) -> tuple[bytes, int, bool]:
        """Garantiza ``need`` bytes desde ``pos``. Devuelve (buf, pos, ok)."""
        if pos:
            buf = buf[pos:]
            pos = 0
        parts = [buf]
        have = len(buf)
        while have < need:
            if self.before_read is not None:
                self.before_read()
            chunk = self._read(CHUNK)
            if not chunk:
                return b"".join(parts), 0, False
            if self._hasher is not None:
                self._hasher.update(chunk)
            self.stats["bytes_read"] += len(chunk)
            parts.append(chunk)
            have += len(chunk)
        return b"".join(parts), 0, True

    def __iter__(self) -> Iterator[tuple[int, int, bytes, int]]:
        buf, pos, ok = self._fill(b"", 0, 4)
        if not ok:
            if buf:
                self.stats["truncated_tail_bytes"] = len(buf)
            raise CaptureFormatError("entrada vacia o demasiado corta para ser pcap/pcapng")
        magic = buf[:4]
        if magic in PCAP_MAGICS:
            self.stats["format"] = "pcap"
            yield from self._iter_pcap(buf)
        elif magic == PCAPNG_MAGIC:
            self.stats["format"] = "pcapng"
            yield from self._iter_pcapng(buf)
        else:
            raise CaptureFormatError(f"numero magico desconocido: {magic.hex()}")

    # -- pcap clasico ---------------------------------------------------------
    def _iter_pcap(self, buf: bytes):
        st = self.stats
        buf, pos, ok = self._fill(buf, 0, 24)
        if not ok:
            st["truncated_tail_bytes"] = len(buf)
            return
        endian, ns_div = PCAP_MAGICS[buf[:4]]
        linktype = struct.unpack_from(endian + "I", buf, 20)[0] & 0x0FFFFFFF
        rec = struct.Struct(endian + "IIII")
        unpack_from = rec.unpack_from
        pos = 24
        n = 0
        maxp = self.max_packets
        blen = len(buf)
        try:
            while True:
                if blen - pos < 16:
                    buf, pos, ok = self._fill(buf, pos, 16)
                    blen = len(buf)
                    if not ok:
                        st["truncated_tail_bytes"] = blen
                        break
                sec, frac, caplen, wirelen = unpack_from(buf, pos)
                end = pos + 16 + caplen
                if end > blen:
                    if caplen > 0x4000000:  # 64 MB: cabecera corrupta
                        st["truncated_tail_bytes"] = blen - pos
                        st["corrupt_record"] = True
                        break
                    buf, pos, ok = self._fill(buf, pos, 16 + caplen)
                    blen = len(buf)
                    if not ok:
                        st["truncated_tail_bytes"] = blen
                        break
                    end = pos + 16 + caplen
                data = buf[pos + 16:end]
                pos = end
                n += 1
                yield (sec * 1_000_000 + frac // ns_div, linktype, data, wirelen)
                if maxp is not None and n >= maxp:
                    st["hit_max_packets"] = True
                    break
        finally:
            st["packets_read"] = n
            st["linktypes"] = {str(linktype): n}

    # -- pcapng ---------------------------------------------------------------
    def _iter_pcapng(self, buf: bytes):
        st = self.stats
        endian = "<"
        ifaces: list[tuple[int, int, int, int]] = []  # (linktype, num, den, offset_us)
        lt_count: dict[int, int] = {}
        n = 0
        maxp = self.max_packets
        pos = 0
        blen = len(buf)
        hdr_le = struct.Struct("<II")
        hdr_be = struct.Struct(">II")
        hdr = hdr_le
        epb = struct.Struct("<IIIII")
        try:
            while True:
                if blen - pos < 12:
                    buf, pos, ok = self._fill(buf, pos, 12)
                    blen = len(buf)
                    if not ok:
                        st["truncated_tail_bytes"] = blen
                        break
                if buf[pos:pos + 4] == PCAPNG_MAGIC:
                    bom = buf[pos + 8:pos + 12]
                    if bom == b"\x4d\x3c\x2b\x1a":
                        endian = "<"
                    elif bom == b"\x1a\x2b\x3c\x4d":
                        endian = ">"
                    else:
                        raise CaptureFormatError("pcapng: marca de orden de bytes invalida")
                    hdr = hdr_le if endian == "<" else hdr_be
                    epb = struct.Struct(endian + "IIIII")
                    ifaces = []  # cada seccion redefine sus interfaces
                btype, total = hdr.unpack_from(buf, pos)
                if total < 12 or total > 0x4000000:
                    st["truncated_tail_bytes"] = blen - pos
                    st["corrupt_record"] = True
                    break
                if pos + total > blen:
                    buf, pos, ok = self._fill(buf, pos, total)
                    blen = len(buf)
                    if not ok:
                        st["truncated_tail_bytes"] = blen
                        break
                body = pos + 8
                bend = pos + total - 4
                if btype == 6:  # Enhanced Packet Block
                    ifid, ts_hi, ts_lo, caplen, wirelen = epb.unpack_from(buf, body)
                    if caplen > bend - (body + 20):
                        caplen = max(0, bend - (body + 20))
                    data = buf[body + 20:body + 20 + caplen]
                    if ifid < len(ifaces):
                        lt, num, den, off = ifaces[ifid]
                    else:
                        lt, num, den, off = 1, 1, 1, 0
                    raw = (ts_hi << 32) | ts_lo
                    ts = raw if (num == 1 and den == 1) else raw * num // den
                    pos += total
                    n += 1
                    lt_count[lt] = lt_count.get(lt, 0) + 1
                    yield (ts + off, lt, data, wirelen)
                    if maxp is not None and n >= maxp:
                        st["hit_max_packets"] = True
                        break
                    continue
                if btype == 1:  # Interface Description Block
                    lt = struct.unpack_from(endian + "H", buf, body)[0]
                    num, den, off = 1, 1, 0  # por defecto 10^-6 s
                    o = body + 8
                    while o + 4 <= bend:
                        code, olen = struct.unpack_from(endian + "HH", buf, o)
                        o += 4
                        if code == 0:
                            break
                        if code == 9 and olen >= 1:  # if_tsresol
                            v = buf[o]
                            units = (1 << (v & 0x7F)) if (v & 0x80) else 10 ** v
                            num, den = 1_000_000, units
                            if num == den:
                                num, den = 1, 1
                        elif code == 14 and olen >= 8:  # if_tsoffset (segundos)
                            off = struct.unpack_from(endian + "q", buf, o)[0] * 1_000_000
                        o += (olen + 3) & ~3
                    ifaces.append((lt, num, den, off))
                elif btype == 3:  # Simple Packet Block: sin marca de tiempo
                    st["packets_without_timestamp"] += 1
                elif btype == 2:  # Packet Block (obsoleto)
                    ifid, _drops, ts_hi, ts_lo, caplen, wirelen = struct.unpack_from(
                        endian + "HHIIII", buf, body)
                    if caplen > bend - (body + 20):
                        caplen = max(0, bend - (body + 20))
                    data = buf[body + 20:body + 20 + caplen]
                    lt, num, den, off = ifaces[ifid] if ifid < len(ifaces) else (1, 1, 1, 0)
                    raw = (ts_hi << 32) | ts_lo
                    ts = raw if (num == 1 and den == 1) else raw * num // den
                    pos += total
                    n += 1
                    lt_count[lt] = lt_count.get(lt, 0) + 1
                    yield (ts + off, lt, data, wirelen)
                    if maxp is not None and n >= maxp:
                        st["hit_max_packets"] = True
                        break
                    continue
                elif btype != 0x0A0D0D0A:
                    st["blocks_skipped"] += 1
                pos += total
        finally:
            st["packets_read"] = n
            st["linktypes"] = {str(k): v for k, v in sorted(lt_count.items())}


def open_capture(path: str, max_packets: int | None = None) -> tuple[PacketReader, BinaryIO]:
    """Abre un archivo de captura en solo lectura. Devuelve (lector, archivo)."""
    f = io.open(path, "rb", buffering=0)
    return PacketReader(f, max_packets=max_packets), f


def open_stream(fileobj: BinaryIO, hash_stream: bool = True) -> PacketReader:
    """Lector sobre un flujo (stdin o tuberia). Calcula SHA-256 de lo consumido."""
    hasher = hashlib.sha256() if hash_stream else None
    return PacketReader(fileobj, hasher=hasher)


def sha256_file(path: str, chunk: int = 1 << 22) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def write_pcap_slice(src: str, dst: str, max_packets: int) -> int:
    """Copia los primeros ``max_packets`` paquetes de ``src`` a un pcap clasico
    nuevo en ``dst`` (microsegundos). Solo lee ``src``. Devuelve los paquetes
    escritos. Si la captura mezcla tipos de enlace, conserva solo el primero."""
    reader, f = open_capture(src, max_packets=None)
    n = 0
    lt0 = None
    try:
        with open(dst, "wb") as out:
            for ts, lt, buf, wire in reader:
                if lt0 is None:
                    lt0 = lt
                    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
                elif lt != lt0:
                    continue
                out.write(struct.pack("<IIII", ts // 1_000_000, ts % 1_000_000, len(buf), wire))
                out.write(buf)
                n += 1
                if n >= max_packets:
                    break
    finally:
        f.close()
    return n
