from pathlib import Path
import mmap
import sys

base, boot, output = map(Path, sys.argv[1:])
payload = boot.read_bytes()
targets = {b"./usr/lib/appFwBoot.so", b"./usr/tool/LeakTracer.so"}
seen = set()

with base.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as image:
    with output.open("xb") as destination:
        offset = unchanged_from = 0
        while image[offset:offset+6] == b"070701":
            header = image[offset:offset+110]
            name_size = int(header[94:102], 16)
            data_size = int(header[54:62], 16)
            name = image[offset+110:offset+109+name_size]
            data_start = (offset+110+name_size+3) & ~3
            data_end = (data_start+data_size+3) & ~3
            if name in targets:
                assert name not in seen and int(header[38:46], 16) == 1
                destination.write(image[unchanged_from:offset+54])
                destination.write(f"{len(payload):08x}".encode())
                destination.write(image[offset+62:data_start])
                destination.write(payload)
                destination.write(b"\x00" * (-len(payload) % 4))
                unchanged_from = data_end
                seen.add(name)
            offset = data_end
        assert seen == targets and name == b"TRAILER!!!"
        destination.write(image[unchanged_from:offset])
        destination.write(b"\x00" * (-destination.tell() % 512))
