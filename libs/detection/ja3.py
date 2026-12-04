"""JA3: fingerprint do cliente TLS a partir do ClientHello.

JA3 = MD5("Versão,Cifras,Extensões,Curvas,FormatosDePonto"), cada lista com valores
decimais separados por "-" e sem valores GREASE (RFC 8701).
Útil para sensores próprios; Suricata e Zeek já entregam o hash pronto.
"""

import hashlib
import struct

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}


class ClientHelloError(ValueError):
    pass


def _u16_list(buf: bytes) -> list[int]:
    return [v for (v,) in struct.iter_unpack("!H", buf) if v not in GREASE]


def ja3_string(record: bytes) -> str:
    """Recebe um registro TLS (começando no byte 0x16) contendo um ClientHello."""
    try:
        if record[0] != 0x16 or record[5] != 0x01:
            raise ClientHelloError("não é um ClientHello")
        p = 9  # 5 bytes do registro + 4 do cabeçalho de handshake
        version = struct.unpack_from("!H", record, p)[0]
        p += 2 + 32  # versão + random
        p += 1 + record[p]  # session id
        (cs_len,) = struct.unpack_from("!H", record, p)
        ciphers = _u16_list(record[p + 2 : p + 2 + cs_len])
        p += 2 + cs_len
        p += 1 + record[p]  # métodos de compressão
        extensions, curves, point_formats = [], [], []
        if p < len(record):
            (ext_total,) = struct.unpack_from("!H", record, p)
            p += 2
            end = p + ext_total
            while p + 4 <= end:
                ext_type, ext_len = struct.unpack_from("!HH", record, p)
                body = record[p + 4 : p + 4 + ext_len]
                if ext_type not in GREASE:
                    extensions.append(ext_type)
                if ext_type == 10 and len(body) >= 2:  # supported_groups
                    curves = _u16_list(body[2 : 2 + struct.unpack_from("!H", body)[0]])
                elif ext_type == 11 and body:  # ec_point_formats
                    point_formats = list(body[1 : 1 + body[0]])
                p += 4 + ext_len
    except (IndexError, struct.error) as exc:
        raise ClientHelloError("ClientHello truncado") from exc

    def join(values):
        return "-".join(str(v) for v in values)

    return ",".join([str(version), join(ciphers), join(extensions), join(curves), join(point_formats)])


def ja3_hash(record: bytes) -> str:
    return hashlib.md5(ja3_string(record).encode(), usedforsecurity=False).hexdigest()
