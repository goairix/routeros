"""读取运营商 bgpd 的 MRT 入站 UPDATE 记录，保留精确前缀、方向和时间戳。"""
import ipaddress
from struct import unpack_from


def networks(data, width):
    while data:
        bits = data[0]
        size = (bits + 7) // 8
        assert bits <= width * 8 and len(data) >= size + 1, "invalid NLRI"
        address = ipaddress.ip_address(data[1 : 1 + size].ljust(width, b"\0"))
        yield str(ipaddress.ip_network((address, bits)))
        data = data[1 + size :]


def events(path):
    data = path.read_bytes()
    result = []
    while data:
        timestamp, kind, sub, length = unpack_from("!IHHI", data)
        record, data = data[12 : 12 + length], data[12 + length :]
        assert len(record) == length and kind in (16, 17), "incomplete BGP4MP record"
        if kind == 17:
            timestamp += unpack_from("!I", record)[0] / 1_000_000
            record = record[4:]
        assert sub in (1, 4), f"unsupported MRT subtype {sub}"
        offset = 4 if sub == 1 else 8
        afi = unpack_from("!H", record, offset + 2)[0]
        width = {1: 4, 2: 16}[afi]
        peer = str(ipaddress.ip_address(record[offset + 4 : offset + 4 + width]))
        msg = record[offset + 4 + 2 * width :]
        assert msg[:16] == b"\xff" * 16 and len(msg) == unpack_from("!H", msg, 16)[0]
        if msg[18] != 2:
            continue
        withdrawn = unpack_from("!H", msg, 19)[0]
        attrs = unpack_from("!H", msg, 21 + withdrawn)[0]
        start = 23 + withdrawn
        changes = [
            ("withdraw", 4, msg[21 : 21 + withdrawn]),
            ("announce", 4, msg[start + attrs :]),
        ]
        attributes = msg[start : start + attrs]
        while attributes:
            flags, code = attributes[:2]
            header = 4 if flags & 16 else 3
            size = int.from_bytes(attributes[2:header], "big")
            val = attributes[header : header + size]
            assert len(val) == size
            attributes = attributes[header + size :]
            if code in (14, 15):
                afi, safi = unpack_from("!HB", val)
                assert safi == 1
                pos = 5 + val[3] if code == 14 else 3
                changes.append(
                    (
                        "announce" if code == 14 else "withdraw",
                        {1: 4, 2: 16}[afi],
                        val[pos:],
                    )
                )
        for direction, width, nlri in changes:
            result.extend(
                (timestamp, peer, direction, p) for p in networks(nlri, width)
            )
    return result
