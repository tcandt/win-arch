// Read-only capture. Python owns file publication and validates every received page.
rpc.exports.dumpcore = function () {
    const module = Process.findModuleByName('360Auto.dll');
    if (!module) return {ok: false, reason: 'module_not_observed'};
    const started = Date.now();
    let imageSize, sections, preferredBase, entryPoint, headerSize;
    try {
        if (module.base.readU16() !== 0x5a4d) throw new Error('Missing MZ signature');
        const peOffset = module.base.add(0x3c).readU32();
        if (peOffset > Math.min(module.size - 256, 1024 * 1024))
            throw new Error('Invalid PE header offset');
        const pe = module.base.add(peOffset);
        if (pe.readU32() !== 0x4550) throw new Error('Missing PE signature');
        const sectionCount = pe.add(6).readU16();
        const optionalSize = pe.add(20).readU16();
        const optional = pe.add(24);
        if (optional.readU16() !== 0x10b || optionalSize < 96 ||
            sectionCount < 1 || sectionCount > 96) throw new Error('Expected bounded PE32');
        imageSize = optional.add(56).readU32();
        headerSize = optional.add(60).readU32();
        preferredBase = ptr(optional.add(28).readU32()).toString();
        entryPoint = optional.add(16).readU32();
        if (!imageSize || imageSize > module.size || imageSize > 128 * 1024 * 1024 ||
            peOffset + 24 + optionalSize + sectionCount * 40 > Math.min(headerSize, imageSize))
            throw new Error('Invalid image or section-table extent');
        sections = [];
        const table = optional.add(optionalSize);
        for (let i = 0; i < sectionCount; i++) {
            const row = table.add(i * 40);
            const name = Array.from(new Uint8Array(row.readByteArray(8)))
                .map(x => String.fromCharCode(x)).join('').split('\0')[0];
            const va = row.add(12).readU32(), virtualSize = row.add(8).readU32();
            const rawSize = row.add(16).readU32();
            if (va + Math.max(virtualSize, rawSize) > imageSize)
                throw new Error('Section exceeds mapped image');
            sections.push({Name: name, BaseAddress: module.base.add(va).toString(),
                VirtualAddress: va, VirtualSize: virtualSize,
                SizeOfRawData: rawSize, PointerToRawData: row.add(20).readU32(),
                Characteristics: row.add(36).readU32(), Protection: []});
        }
    } catch (error) {
        return {ok: false, reason: 'pe_metadata_unavailable', error: String(error)};
    }
    const pages = [];
    let captured = 0, skipped = 0;
    for (let offset = 0; offset < imageSize; offset += 4096) {
        const address = module.base.add(offset), size = Math.min(4096, imageSize - offset);
        const range = Process.findRangeByAddress(address);
        const page = {offset, size, protection: range ? range.protection : null, status: 'unreadable'};
        if (range && range.protection[0] === 'r' &&
            address.add(size).compare(range.base.add(range.size)) <= 0) {
            try {
                const bytes = address.readByteArray(size);
                send({kind: 'core_memory_chunk', offset, size}, bytes);
                captured += size;
                page.status = 'captured';
            } catch (error) { page.error = String(error); }
        }
        if (page.status !== 'captured') skipped++;
        pages.push(page);
    }
    for (const section of sections) {
        const end = section.VirtualAddress + Math.max(section.VirtualSize, section.SizeOfRawData);
        for (const page of pages) {
            const lo = Math.max(page.offset, section.VirtualAddress);
            const hi = Math.min(page.offset + page.size, end);
            if (lo >= hi) continue;
            const ranges = section.Protection, last = ranges[ranges.length - 1];
            if (last && last.offset + last.size === lo && last.protection === page.protection &&
                last.status === page.status) last.size += hi - lo;
            else ranges.push({offset: lo, size: hi - lo, protection: page.protection, status: page.status});
        }
    }
    const metadata = {ok: captured > 0, kind: 'raw_mapped_memory', module_name: module.name,
        module_path: module.path, BaseAddress: module.base.toString(), preferred_image_base: preferredBase,
        EntryPointRva: entryPoint, SizeOfHeaders: headerSize, image_size: imageSize,
        captured_bytes: captured, skipped_pages: skipped, sections, pages,
        started_ms: started, finished_ms: Date.now(), snapshot_atomic: false,
        iat_repaired: false, unpack_complete: 'unknown'};
    send({kind: 'core_memory_complete', metadata});
    return metadata;
};
