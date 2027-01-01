"""PCAP and PCAPNG parsing: Ethernet/raw IP/SLL, IPv4/IPv6, TCP/UDP and DNS questions."""
import ipaddress
import re
import struct
from collections import defaultdict

NAME = "network"
WHOLE_FILE = True
MAX_PACKETS = 2000000
MAX_STREAM_BYTES = 128*1024*1024    # All TCP directions together, held in memory


def supports(a, data):
    return a.kind in {"pcap", "pcapng"}


def dns_name(packet, start, depth=0):
    if depth > 12:
        raise ValueError("DNS pointer recursion")
    labels = []
    pos = start
    while pos < len(packet):
        n = packet[pos]
        pos += 1
        if n == 0:
            return ".".join(labels), pos
        if n & 0xc0 == 0xc0:
            if pos >= len(packet):
                raise ValueError("truncated DNS pointer")
            sub, _ = dns_name(packet, ((n & 0x3f) << 8) | packet[pos], depth+1)
            labels.append(sub)
            return ".".join(labels), pos+1
        if n > 63 or pos+n > len(packet):
            raise ValueError("invalid DNS label")
        labels.append(packet[pos:pos+n].decode("ascii", "replace"))
        pos += n
        if len(labels) > 127:
            raise ValueError("too many DNS labels")
    raise ValueError("truncated DNS name")


def transport(packet, linktype):
    if linktype == 1:
        if len(packet) < 14:
            return None
        ethertype = int.from_bytes(packet[12:14], "big")
        off = 14
        for _ in range(2):
            if ethertype in (0x8100, 0x88a8) and len(packet) >= off+4:
                ethertype = int.from_bytes(packet[off+2:off+4], "big")
                off += 4
        if ethertype not in (0x800, 0x86dd):
            return None
        packet = packet[off:]
    elif linktype == 113:
        packet = packet[16:]
    elif linktype == 276:
        packet = packet[20:]
    elif linktype not in (101, 228, 229):
        return None
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 15)*4
        total = int.from_bytes(packet[2:4], "big")
        if ihl < 20 or total < ihl or len(packet) < total:
            return None
        if int.from_bytes(packet[6:8], "big") & 0x3fff:
            return "fragment"
        src, dst = str(ipaddress.ip_address(packet[12:16])), str(ipaddress.ip_address(packet[16:20]))
        protocol, payload = packet[9], packet[ihl:total]
    elif version == 6:
        if len(packet) < 40:
            return None
        length = int.from_bytes(packet[4:6], "big")
        if len(packet) < 40+length:
            return None
        src, dst = str(ipaddress.ip_address(packet[8:24])), str(ipaddress.ip_address(packet[24:40]))
        protocol, payload = packet[6], packet[40:40+length]
        if protocol in (0, 43, 44, 50, 51, 60):
            return "ipv6-extension"
    else:
        return None
    if protocol == 6 and len(payload) >= 20:
        sport, dport, seq = struct.unpack_from("!HHI", payload)
        off = (payload[12] >> 4)*4
        if off < 20 or off > len(payload):
            return None
        # SYN consumes one sequence number.
        seq = (seq + (1 if payload[13] & 2 else 0)) & 0xffffffff
        return "tcp", src, sport, dst, dport, seq, payload[off:]
    if protocol == 17 and len(payload) >= 8:
        sport, dport, length = struct.unpack_from("!HHH", payload)
        if length < 8 or length > len(payload):
            return None
        return "udp", src, sport, dst, dport, 0, payload[8:length]
    return None


def reassemble(segments):
    """Yield contiguous sequence ranges; gaps never get silently concatenated."""
    current = bytearray()
    end = None
    start = None
    for seq, payload in sorted(segments, key=lambda pair: pair[0]):
        if end is None or seq > end:
            if current:
                yield start, bytes(current)
            current = bytearray(payload)
            start, end = seq, seq+len(payload)
        elif seq+len(payload) > end:
            current.extend(payload[end-seq:])
            end = seq+len(payload)
    if current:
        yield start, bytes(current)


def ng_packets(ctx, a, data):
    """Yield interface, link type, UTC time and bytes from PCAPNG blocks."""
    pos, section, endian = 0, -1, None
    for _ in range(2*MAX_PACKETS):
        ctx.checkpoint()
        if pos == len(data):
            return
        if len(data)-pos < 12:
            raise ValueError(f"truncated PCAPNG block at {pos}")
        if data[pos:pos+4] == b"\x0a\x0d\x0d\x0a":
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(data[pos+8:pos+12])
            section += 1
            interfaces = []
        if not endian:
            raise ValueError(f"bad PCAPNG section or byte order at {pos}")
        kind, size = struct.unpack_from(endian+"II", data, pos)
        if size < 12 or size % 4 or size > len(data)-pos or struct.unpack_from(endian+"I", data, pos+size-4)[0] != size:
            raise ValueError(f"invalid PCAPNG block length at {pos}")
        body = data[pos+8:pos+size-4]
        pos += size
        if kind == 0x0a0d0d0a:
            if len(body) < 16 or struct.unpack_from(endian+"H",body,4)[0] != 1:
                raise ValueError("invalid or unsupported PCAPNG section")
        elif kind == 1:
            if len(body) < 8 or len(interfaces) >= 256:
                raise ValueError("invalid PCAPNG interface or interface limit reached")
            link, _, snap = struct.unpack_from(endian+"HHI", body)
            unit, delta, off = 1000000, 0, 8
            while off+4 <= len(body):
                ctx.checkpoint()
                code, n = struct.unpack_from(endian+"HH", body, off)
                off += 4
                if code == 0:
                    break
                if off+n > len(body):
                    raise ValueError("truncated PCAPNG interface option")
                if code == 9 and n == 1:
                    v = body[off]
                    unit = (2 if v & 128 else 10)**(v & 127)
                if code == 14 and n == 8:
                    delta = struct.unpack_from(endian+"q", body, off)[0]
                off += (n+3) & ~3
            interfaces.append((link, snap, unit, delta))
        elif kind in (6, 3, 2):
            header = 4 if kind == 3 else 20
            if len(body) < header:
                raise ValueError("truncated PCAPNG packet header")
            idx = 0 if kind == 3 else struct.unpack_from(endian+("I" if kind == 6 else "H"), body)[0]
            if idx >= len(interfaces):
                ctx.warn(f"{a.id}: unknown PCAPNG interface {idx}, packet skipped.")
                continue
            link, snap, unit, delta = interfaces[idx]
            if kind == 3:
                original = struct.unpack_from(endian+"I", body)[0]
                captured = min(original, snap or original)
                stamp = None
            else:
                hi, lo, captured, original = struct.unpack_from(endian+"IIII", body, 4)
                stamp = ((hi << 32) | lo)/unit + delta
            if captured > len(body)-header or captured > original:
                ctx.warn(f"{a.id}: invalid PCAPNG packet length, packet skipped.")
                continue
            yield (section, idx), link, stamp, bytes(body[header:header+captured])
    ctx.warn(f"{a.id}: PCAPNG block limit reached.")


def classic_packets(ctx, a, data):
    if len(data) < 24:
        raise ValueError("truncated PCAP header")
    little = data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    nano = data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    endian = "<" if little else ">"
    linktype = struct.unpack_from(endian+"I", data, 20)[0] & 0xffff
    pos = 24
    while pos+16 <= len(data):
        ctx.checkpoint()
        seconds, fraction, captured, original = struct.unpack_from(endian+"IIII", data, pos)
        pos += 16
        if captured > len(data)-pos:
            ctx.warn(f"{a.id}: truncated PCAP packet at {pos}.")
            break
        payload = data[pos:pos+captured]
        pos += captured
        yield (0, 0), linktype, seconds+fraction/(1e9 if nano else 1e6), payload
    if pos < len(data):
        ctx.warn(f"{a.id}: incomplete PCAP record at {pos}.")


def analyze(ctx, a, data):
    flows = defaultdict(list)
    datagrams, ports = {}, {}
    flow_sizes, total = defaultdict(int), 0
    flow_limit = 2000 if ctx.config.large_files else 256
    dns, links, packets = [], set(), 0
    first_time, last_time = None, None
    reader = ng_packets if a.kind == "pcapng" else classic_packets
    stream = reader(ctx, a, data)
    while packets < MAX_PACKETS:
        try:
            interface, linktype, timestamp, payload = next(stream)
        except StopIteration:
            break
        except ValueError as exc:
            ctx.warn(f"{a.id}: {exc}")
            break
        packets += 1
        links.add(linktype)
        if timestamp is not None:
            first_time = timestamp if first_time is None else min(timestamp, first_time)
            last_time = timestamp if last_time is None else max(timestamp, last_time)
        if linktype not in (1, 101, 113, 228, 229, 276):
            ctx.warn(f"{a.id}: unsupported capture linktype {linktype}.")
            continue
        result = transport(payload, linktype)
        if isinstance(result, str):
            ctx.warn(f"{a.id}: {result} packets skipped; use TShark for more complete reassembly.")
            continue
        if not result:
            continue
        proto, src, sport, dst, dport, seq, body = result
        if proto == "tcp" and body:
            key = (src, sport, dst, dport, *interface)
            if key not in flows and len(flows) >= flow_limit:
                ctx.warn(f"{a.id}: TCP flow limit reached.")
                continue
            if flow_sizes[key]+len(body) <= ctx.memory_limit and total+len(body) <= MAX_STREAM_BYTES:
                flows[key].append((seq, body))
                total += len(body)
                flow_sizes[key] += len(body)
            else:
                ctx.warn(f"{a.id}: TCP flow byte limit reached.")
        if proto == "udp" and ctx.config.mode == "deep":
            group = (src, dst, dport, *interface)
            key = (src, sport, dst, dport, *interface)
            if group in ports or len(ports) < 256:
                seqs = ports.setdefault(group, [])
                if len(seqs) < 4096:
                    seqs.append((packets, sport))
            if 0 < len(body) <= 256 and (key in datagrams or len(datagrams) < 256):
                stream_data, spans = datagrams.setdefault(key,(bytearray(),[]))
                if len(stream_data)+len(body) <= min(ctx.config.max_child_bytes,65536):
                    spans.append((len(stream_data),packets))
                    stream_data.extend(body)
        if proto == "udp" and (sport == 53 or dport == 53) and len(body) >= 12:
            try:
                off = 12
                for _ in range(min(int.from_bytes(body[4:6], "big"), 20)):
                    name, off = dns_name(body, off)
                    if off+4 > len(body):
                        raise ValueError("truncated question")
                    off += 4
                    if len(dns) < 5000:
                        dns.append(name)
                    ctx.add(a, "ioc", "DNS question", name, "high", "pcap-dns", details={"packet": packets, "timestamp_epoch": timestamp})
            except ValueError:
                pass
    if packets >= MAX_PACKETS:
        ctx.warn(f"{a.id}: packet-count limit reached.")
    a.metadata["pcap"] = {"packets": packets, "linktype": next(iter(links)) if len(links) == 1 else None, "linktypes": sorted(links), "tcp_directions": len(flows),
                          "first_timestamp_epoch": first_time, "last_timestamp_epoch": last_time}
    for i, (key, segments) in enumerate(flows.items()):
        ctx.checkpoint()
        for j, (start, body) in enumerate(reassemble(segments)):
            ctx.derive(a, body, f"tcp-{i}-{j}.bin", "tcp-sequence-reassembly",
                       {"flow": list(key[:4]), "section_interface": list(key[4:]), "start_sequence": start, "note": "Directional contiguous range; sequence wrap/connection reuse not resolved."})
            user = re.search(rb"(?im)^USER +([^\r\n]+)", body)
            password = re.search(rb"(?im)^PASS +([^\r\n]+)", body)
            if password:
                value = password[1].decode("utf-8", "replace")
                ctx.add(a, "credential", "FTP/POP-style login candidate", ((user[1].decode("utf-8", "replace")+":") if user else "password=")+value,
                        "medium", "tcp-login-lines", details={"flow": list(key[:4]), "section_interface": list(key[4:]), "verified": False})
    if datagrams or ports:
        udp_clues(ctx, a, datagrams, ports)
    if dns:
        ctx.derive(a, "\n".join(dict.fromkeys(dns)).encode(), "dns-questions.txt", "dns-question-list")


def udp_clues(ctx, a, datagrams, ports):
    """Capture-order hypotheses, not reliable UDP transport reassembly."""
    from .text import matches
    for i,(key,(body,spans)) in enumerate(datagrams.items()):
        ctx.checkpoint()
        if len(spans) < 2 or not next(matches(ctx,body),None):
            continue
        ctx.derive(a,bytes(body),f"udp-{i}.bin","udp-payload-sequence",
                   {"flow":list(key[:4]),"section_interface":list(key[4:]),
                    "packets":len(spans),"packet_offsets":spans[:512],
                    "note":"Concatenated short payloads in capture order. Gaps and duplicates possible."})
    for i,(key,series) in enumerate(ports.items()):
        ctx.checkpoint()
        if len(series)<6 or len(set(v for _,v in series))<5:
            continue
        # Common numeric carriers use a fixed high part plus one ASCII byte.
        for radix in (1000,256):
            high = series[0][1]//radix
            if any(v//radix!=high for _,v in series):
                continue
            body = bytes((v%radix if 32<=v%radix<127 else 0) for _,v in series)
            if not next(matches(ctx,body),None):
                continue
            ctx.derive(a,body,f"udp-ports-{i}.bin","udp-source-port-bytes",
                       {"src":key[0],"dst":key[1],"destination_port":key[2],"section_interface":list(key[3:]),
                        "base":high*radix,"packet_numbers":[n for n,_ in series],
                        "note":"Heuristic. Non-printable values become NUL separators."})
            break
