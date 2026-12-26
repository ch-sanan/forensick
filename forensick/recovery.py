"""Native FAT deleted-file recovery, with optional Sleuth Kit fallback for other filesystems."""
import math
import re
import time
from pathlib import Path


def native_fat(ctx, a):
    with Path(a.path).open("rb") as source:
        image_size = Path(a.path).stat().st_size
        candidates = [ctx.config.disk_offset*512]
        if ctx.config.disk_offset == 0:
            mbr = source.read(512)
            if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa":
                for i in range(4):
                    part = mbr[446+i*16:462+i*16]
                    if part[4] in (1,4,6,11,12,14):
                        candidates.append(int.from_bytes(part[8:12], "little")*512)
        geometry = None
        for offset in candidates:
            source.seek(offset)
            b = source.read(512)
            if len(b) < 512 or b[510:512] != b"\x55\xaa":
                continue
            sector = int.from_bytes(b[11:13], "little")
            spc = b[13]
            reserved = int.from_bytes(b[14:16], "little")
            fats = b[16]
            root_entries = int.from_bytes(b[17:19], "little")
            sectors = int.from_bytes(b[19:21], "little") or int.from_bytes(b[32:36], "little")
            fat_sectors = int.from_bytes(b[22:24], "little") or int.from_bytes(b[36:40], "little")
            if sector not in (512,1024,2048,4096) or not spc or spc & (spc-1) or spc>128 or not reserved or fats not in (1,2) or not fat_sectors:
                continue
            root_sectors = (root_entries*32+sector-1)//sector
            data_sector = reserved+fats*fat_sectors+root_sectors
            clusters = (sectors-data_sector)//spc
            if clusters <= 0 or offset+sectors*sector > image_size:
                continue
            bits = 12 if clusters < 4085 else 16 if clusters < 65525 else 32
            if (bits == 32 and root_entries != 0) or (bits != 32 and root_entries == 0):
                continue
            geometry = offset, sector, spc, reserved, fats, root_entries, fat_sectors, root_sectors, data_sector, clusters, bits, b
            break
        if geometry is None:
            return False
        offset,sector,spc,reserved,fats,root_entries,fat_sectors,root_sectors,data_sector,clusters,bits,b = geometry
        cluster_bytes = sector*spc
        fat_start = offset+reserved*sector
        data_start = offset+data_sector*sector
        eoc = {12:0xff8,16:0xfff8,32:0xffffff8}[bits]
        def fat_entry(cluster):
            loc = cluster*bits//8
            if loc+4 > fat_sectors*sector and bits==32 or loc+2 > fat_sectors*sector:
                raise ValueError("FAT entry outside allocation table")
            source.seek(fat_start+loc)
            value = int.from_bytes(source.read(4 if bits==32 else 2), "little")
            if bits==12:
                value = value>>4 if cluster & 1 else value & 0xfff
            return value & (0xfffffff if bits==32 else (1<<bits)-1)
        def cluster_read(cluster):
            if not 2 <= cluster < clusters+2:
                raise ValueError("FAT cluster outside volume")
            source.seek(data_start+(cluster-2)*cluster_bytes)
            return source.read(cluster_bytes)
        def chain(start, limit):
            seen = set()
            current = start
            while 2 <= current < clusters+2 and current not in seen and len(seen)<limit:
                ctx.checkpoint()
                seen.add(current)
                yield current
                current = fat_entry(current)
                if current == 0 or current >= eoc:
                    break
        if bits==32:
            root_cluster = int.from_bytes(b[44:48], "little") & 0xfffffff
            directories = [("", root_cluster)]
        else:
            directories = [("", None)]
        visited = set()
        recovered = 0
        scanned_entries = 0
        ctx.add(a,"metadata","FAT volume detected",f"FAT{bits} at byte {offset}","high","fat-geometry",
                details={"sector_size":sector,"cluster_size":cluster_bytes})
        while directories and len(visited)<1000 and recovered<ctx.config.max_recover:
            label, first = directories.pop(0)
            if first in visited:
                continue
            visited.add(first)
            if first is None:
                source.seek(offset+(reserved+fats*fat_sectors)*sector)
                blocks = [source.read(root_entries*32)]
            else:
                blocks = (cluster_read(c) for c in chain(first,4096))
            stop = False
            for block in blocks:
                for pos in range(0,len(block)-31,32):
                    ctx.checkpoint()
                    scanned_entries += 1
                    if scanned_entries>200000:
                        ctx.warn(f"{a.id}: FAT directory-entry limit reached.")
                        return True
                    entry = block[pos:pos+32]
                    if entry[0]==0:
                        stop=True
                        break
                    attr = entry[11]
                    if attr==0x0f or attr & 8:
                        continue
                    deleted = entry[0]==0xe5
                    name = (b"_"+entry[1:8] if deleted else entry[:8]).decode("cp437","replace").rstrip()
                    ext = entry[8:11].decode("cp437","replace").rstrip()
                    full_name = name+("."+ext if ext else "")
                    start = int.from_bytes(entry[26:28],"little")
                    if bits==32:
                        start |= int.from_bytes(entry[20:22],"little")<<16
                    if attr & 16:
                        if not deleted and name not in (".","..") and start>=2:
                            directories.append((label+full_name+"/",start))
                        continue
                    if not deleted:
                        continue
                    size = int.from_bytes(entry[28:32],"little")
                    if size == 0 or size>ctx.config.max_child_bytes or size>ctx.config.max_extracted_bytes-ctx.extracted_bytes:
                        ctx.warn(f"{a.id}: FAT deleted member skipped (empty/byte limit): {full_name}")
                        continue
                    count = math.ceil(size/cluster_bytes)
                    method = "retained-fat-chain"
                    chosen = list(chain(start,count))
                    if len(chosen)<count or (count==1 and fat_entry(start)==0):
                        method="contiguous-unallocated-guess"
                        chosen=list(range(start,start+count))
                        if any(c>=clusters+2 or c<2 or fat_entry(c)!=0 for c in chosen):
                            ctx.warn(f"{a.id}: FAT recovery candidate overlaps allocated/invalid clusters: {full_name}")
                            continue
                    content=b"".join(cluster_read(c) for c in chosen)[:size]
                    child=ctx.derive(a,content,label+full_name,"fat-deleted-recovery",
                        {"filesystem":f"FAT{bits}","start_cluster":start,"volume_byte_offset":offset,"recovery_method":method,
                         "certainty":"candidate; deleted content may be overwritten or fragmented", "filename_first_character":"unknown"})
                    if child:
                        recovered += 1
                        ctx.add(a,"clue","Deleted FAT file recovery candidate",label+full_name,"medium","fat-deleted-recovery",
                                details={"child":child.id,"method":method,"bytes":len(content)})
                    if recovered>=ctx.config.max_recover:
                        break
                if stop or recovered>=ctx.config.max_recover:
                    break
        a.metadata["fat_recovery"]={"recovered_candidates":recovered,"directory_entries_scanned":scanned_entries}
        return True


def recover(ctx,a):
    from .external import bounded_command, unsafe_for_batch, which
    try:
        if native_fat(ctx,a):
            return
    except ValueError as exc:
        ctx.warn(f"{a.id}: native FAT recovery: {exc}")
    fls,icat=which("fls"),which("icat")
    if not fls or not icat:
        ctx.warn(f"{a.id}: not a supported FAT volume; deleted recovery on other filesystems requires Sleuth Kit fls and icat.")
        return
    if unsafe_for_batch([fls,a.path]) or unsafe_for_batch([icat,a.path]):
        ctx.warn(f"{a.id}: recovery skipped, the image path contains characters that a batch-file tool would run as commands.")
        return
    def run(argv,binary=False,cap=4*1024*1024):
        ctx.checkpoint()
        result=bounded_command(argv,min(ctx.config.tool_timeout,ctx.config.budget-(time.perf_counter()-ctx.started)),cap=cap,binary=binary,cwd=ctx.output)
        content=result.pop("output")
        result.update(artifact=a.id,tool="deleted-recovery")
        ctx.tool_runs.append(result)
        return result,content
    args=[fls,"-r","-d","-p","-o",str(ctx.config.disk_offset),a.path]
    result,listing=run(args)
    ctx.derive(a,listing,"deleted-file-list.txt","fls-deleted-list",{"tool_output":True})
    if result["returncode"]!=0 or result["status"]!="completed":
        ctx.warn(f"{a.id}: deleted-file enumeration failed/limited; check tool output and --disk-offset.")
        return
    count=0
    for line in listing.decode("utf-8","replace").splitlines():
        # fls deleted regular file: r/r * 12-128-1: name ; ignore directories/special types.
        match=re.match(r"^r/\S\s+\*\s+(\d+(?:-\d+){0,2})(?:\(realloc\))?:\s*(.*)$",line)
        if not match:
            continue
        if count>=ctx.config.max_recover:
            ctx.warn(f"{a.id}: deleted recovery count limit reached.")
            break
        inode,name=match.groups()
        result,content=run([icat,"-r","-o",str(ctx.config.disk_offset),a.path,inode],True,ctx.config.max_child_bytes)
        if result["returncode"]==0 and result["status"]=="completed":
            ctx.derive(a,content,name or f"inode-{inode}.bin","tsk-deleted-recovery",
                       {"inode":inode,"sector_offset":ctx.config.disk_offset,"certainty":"recovery candidate; content may be overwritten"})
            count+=1
        else:
            ctx.warn(f"{a.id}: icat failed/limited for inode {inode}.")
