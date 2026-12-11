"""Small, dependency-free validator for the project's Windows x86 DLL.

This only reads a file. It never loads or executes the image being inspected.
"""

from dataclasses import dataclass
from pathlib import Path
import struct


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def end(self):
        return self.rva + max(self.virtual_size, self.raw_size)


class PEImage:
    MAX_FILE_SIZE = 512 * 1024 * 1024

    @classmethod
    def from_path(cls, path):
        path = Path(path)
        if path.stat().st_size > cls.MAX_FILE_SIZE:
            raise ValueError('DLL file exceeds the 512 MiB source-image validation limit')
        return cls(path.read_bytes())

    def __init__(self, data):
        self.data = data
        if len(data) < 64 or data[:2] != b'MZ':
            raise ValueError('DLL does not have a valid DOS/PE header')
        nt = self.unpack('<I', 60)[0]
        if nt < 64 or self.read_file(nt, 4) != b'PE\0\0':
            raise ValueError('DLL does not have a valid PE signature')
        (self.machine, section_count, _, _, _, optional_size,
         self.characteristics) = self.unpack('<HHIIIHH', nt + 4)
        optional = nt + 24
        self.read_file(optional, optional_size)
        if optional_size < 96:
            raise ValueError('DLL optional header is truncated')
        magic = self.unpack('<H', optional)[0]
        if self.machine != 0x14c or magic != 0x10b:
            raise ValueError(
                f'Expected a Windows x86 (PE32) image; machine={self.machine:#06x}, magic={magic:#06x}'
            )
        if not 1 <= section_count <= 96:
            raise ValueError('DLL section count is invalid')
        self.entry_rva = self.unpack('<I', optional + 16)[0]
        self.image_base, section_alignment, file_alignment = self.unpack('<III', optional + 28)
        self.image_size, self.header_size = self.unpack('<II', optional + 56)
        self.dll_characteristics = self.unpack('<H', optional + 70)[0]
        self.section_alignment = section_alignment
        for name, alignment in (('section', section_alignment), ('file', file_alignment)):
            if not alignment or alignment & (alignment - 1):
                raise ValueError(f'DLL {name} alignment is invalid')
        if section_alignment < file_alignment:
            raise ValueError('DLL section alignment is smaller than its file alignment')
        if (not self.image_size or self.image_size % section_alignment
                or self.header_size % file_alignment or self.header_size > self.image_size):
            raise ValueError('DLL image/header size or alignment is invalid')
        self.read_file(0, self.header_size)
        directory_count = self.unpack('<I', optional + 92)[0]
        if directory_count > (optional_size - 96) // 8:
            raise ValueError('DLL data directories exceed the optional header')
        self.directories = [self.unpack('<II', optional + 96 + index * 8)
                            for index in range(directory_count)]
        section_table = optional + optional_size
        if section_table + section_count * 40 > self.header_size:
            raise ValueError('DLL section table exceeds SizeOfHeaders')
        self.sections = []
        for index in range(section_count):
            offset = section_table + index * 40
            name = self.read_file(offset, 8).split(b'\0', 1)[0].decode('ascii', 'replace')
            virtual_size, rva, raw_size, raw_offset = self.unpack('<IIII', offset + 8)
            characteristics = self.unpack('<I', offset + 36)[0]
            section = Section(name, rva, virtual_size, raw_offset, raw_size, characteristics)
            if (rva % section_alignment or rva < self.header_size
                    or section.end > self.image_size or section.end > 0xffffffff):
                raise ValueError(f'DLL section {name} exceeds the image or is misaligned')
            if raw_size:
                if raw_offset < self.header_size:
                    raise ValueError(f'DLL section {name} overlaps the headers on disk')
                self.read_file(raw_offset, raw_size)
            self.sections.append(section)
        ordered = sorted(self.sections, key=lambda section: section.rva)
        for left, right in zip(ordered, ordered[1:]):
            if left.end > right.rva:
                raise ValueError('DLL virtual sections overlap')
        expected_size = ((max(section.end for section in self.sections) + section_alignment - 1)
                         // section_alignment * section_alignment)
        if self.image_size != expected_size:
            raise ValueError(
                f'SizeOfImage ({self.image_size:#x}) does not match the section layout ({expected_size:#x}); rebuild the DLL'
            )
        if self.image_base + self.image_size > 0x100000000:
            raise ValueError('DLL preferred image range overflows the x86 address space')

    def read_file(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError('DLL contains a truncated or out-of-bounds file range')
        return self.data[offset:offset + size]

    def unpack(self, pattern, offset):
        return struct.unpack(pattern, self.read_file(offset, struct.calcsize(pattern)))

    def section_for_range(self, rva, size):
        if rva < 0 or size < 0 or rva > self.image_size or size > self.image_size - rva:
            raise ValueError('DLL RVA exceeds SizeOfImage')
        for section in self.sections:
            if section.rva <= rva and rva + size <= section.end:
                return section
        raise ValueError('DLL RVA does not lie within a single image section')

    def file_range(self, rva):
        """Return file offset and initialized bytes remaining at an RVA."""
        if 0 <= rva < self.header_size:
            return rva, self.header_size - rva
        section = self.section_for_range(rva, 1)
        relative = rva - section.rva
        if relative >= section.raw_size:
            raise ValueError('DLL RVA points into uninitialized data, not bytes in the file')
        return section.raw_offset + relative, section.raw_size - relative

    def read_rva(self, rva, size):
        offset, available = self.file_range(rva)
        if size < 0 or size > available or rva + size > self.image_size:
            raise ValueError('DLL RVA range exceeds its initialized section data')
        return self.read_file(offset, size)

    def string_rva(self, rva, limit=512):
        offset, available = self.file_range(rva)
        data = self.read_file(offset, min(available, limit))
        end = data.find(b'\0')
        if end < 0:
            raise ValueError('DLL export name is not terminated within its file-backed range')
        return data[:end]

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def import_libraries(self):
        """Return direct, ordinary import basenames without loading any image.

        The inventory covers IMAGE_IMPORT_DESCRIPTOR entries, not delay imports
        or recursive dependencies. API-set contract names are preserved; they
        are not assumed to name files on disk. This validates descriptor/name
        bounds and initial thunk cells, without resolving imported functions.
        """
        rva, size = self.directory(1)
        if not rva and not size:
            return ()
        if not rva or size < 20:
            raise ValueError('DLL import directory RVA/size is invalid')
        data = self.read_rva(rva, size)
        libraries = []
        seen = set()
        # A bounded descriptor walk also rejects missing terminators. Strings
        # and thunk tables may be outside the directory but must be in bounds.
        for index in range(min(len(data) // 20, 4096)):
            lookup, timestamp, forwarders, name_rva, address_table = struct.unpack_from(
                '<5I', data, index * 20)
            if not any((lookup, timestamp, forwarders, name_rva, address_table)):
                return tuple(libraries)
            if not name_rva or not address_table:
                raise ValueError('DLL import descriptor has no name or address table')
            self.read_rva(address_table, 4)
            if lookup:
                self.read_rva(lookup, 4)
            offset, available = self.file_range(name_rva)
            raw_name = self.read_file(offset, min(available, 512))
            end = raw_name.find(b'\0')
            if end < 0:
                raise ValueError('DLL import name is not terminated within its file-backed range')
            raw_name = raw_name[:end]
            if (not raw_name or any(byte < 32 or byte >= 127 for byte in raw_name)
                    or any(separator in raw_name for separator in (b'/', b'\\', b':'))
                    or raw_name in (b'.', b'..')):
                raise ValueError('DLL import name must be a nonempty printable ASCII basename')
            name = raw_name.decode('ascii')
            key = name.lower()
            if key not in seen:
                libraries.append(name)
                seen.add(key)
        if len(data) // 20 >= 4096:
            raise ValueError('DLL import descriptor count exceeds the source validation limit')
        raise ValueError('DLL import directory has no complete null descriptor terminator')

    def export_rva(self, wanted):
        rva, size = self.directory(0)
        if not rva or size < 40:
            raise ValueError('DLL has no valid export directory')
        self.read_rva(rva, size)
        directory = struct.unpack('<IIHHIIIIIII', self.read_rva(rva, 40))
        function_count, name_count, functions, names, ordinals = directory[6:]
        if not 0 < function_count <= 65536 or not 0 < name_count <= 65536:
            raise ValueError('DLL export count is invalid')
        function_table = self.read_rva(functions, function_count * 4)
        name_table = self.read_rva(names, name_count * 4)
        ordinal_table = self.read_rva(ordinals, name_count * 2)
        found = None
        for index in range(name_count):
            name_rva = struct.unpack_from('<I', name_table, index * 4)[0]
            ordinal = struct.unpack_from('<H', ordinal_table, index * 2)[0]
            if ordinal >= function_count:
                raise ValueError('DLL export ordinal exceeds the function table')
            if self.string_rva(name_rva) != wanted:
                continue
            address = struct.unpack_from('<I', function_table, ordinal * 4)[0]
            if found is not None:
                raise ValueError('DLL contains duplicate diagnostic exports')
            if rva <= address < rva + size:
                raise ValueError('Source diagnostics must be data in this DLL, not a forwarded export')
            self.section_for_range(address, 1)
            found = address
        if found is None:
            raise ValueError('DLL has no SkeetDiagnosticsV1 export. Run DERLE.cmd to rebuild this updated source.')
        return found

    def source_diagnostics(self):
        if not self.characteristics & 0x2000:
            raise ValueError('The source client must be a DLL, not an executable')
        self.import_libraries()
        if self.characteristics & 0x0001 or not all(self.directory(5)):
            raise ValueError('DLL base relocations are missing or stripped; rebuild the source before loading')
        relocation_rva, relocation_size = self.directory(5)
        relocations = self.read_rva(relocation_rva, relocation_size)
        relocation_targets = set()
        offset = 0
        while offset < len(relocations):
            if len(relocations) - offset < 8:
                raise ValueError('DLL relocation block header is truncated')
            page, block_size = struct.unpack_from('<II', relocations, offset)
            if not page and not block_size and not any(relocations[offset:]):
                break  # Some linkers pad the directory with zero bytes.
            if page % 4096 or block_size < 8 or block_size % 4 or block_size > len(relocations) - offset:
                raise ValueError('DLL relocation block is invalid')
            for entry_offset in range(offset + 8, offset + block_size, 2):
                entry = struct.unpack_from('<H', relocations, entry_offset)[0]
                kind, displacement = entry >> 12, entry & 0x0fff
                if kind == 0:  # IMAGE_REL_BASED_ABSOLUTE is padding.
                    continue
                if kind != 3:  # This x86 toolchain emits IMAGE_REL_BASED_HIGHLOW.
                    raise ValueError('DLL contains an unsupported x86 source relocation type')
                target = page + displacement
                self.section_for_range(target, 4)
                relocation_targets.add(target)
            offset += block_size
        if not relocation_targets:
            raise ValueError('DLL relocation directory has no x86 address fixups')
        if not self.dll_characteristics & 0x0040:
            raise ValueError('DLL ASLR (DYNAMIC_BASE) flag is missing; rebuild this updated source')
        descriptor = self.export_rva(b'SkeetDiagnosticsV1')
        if not {descriptor + 12, descriptor + 16}.issubset(relocation_targets):
            raise ValueError('DLL diagnostic pointers have no ASLR relocations; rebuild the source')
        magic, version, size, status, error, capacity = struct.unpack('<6I', self.read_rva(descriptor, 24))
        if magic != 0x31444b53 or version != 1 or size != 24 or capacity != 4096:
            raise ValueError('DLL diagnostic descriptor version/layout is unsupported; rebuild the source')
        status_rva, error_rva = status - self.image_base, error - self.image_base
        for rva, length in ((status_rva, 4), (error_rva, capacity)):
            section = self.section_for_range(rva, length)
            if not section.characteristics & 0x80000000:
                raise ValueError('DLL diagnostic storage is not in a writable image section')
        if status_rva < error_rva + capacity and error_rva < status_rva + 4:
            raise ValueError('DLL diagnostic status overlaps its error buffer')
        return status_rva, error_rva

    def summary(self):
        return (f'Windows x86 DLL; file={len(self.data):,} bytes; '
                f'SizeOfImage={self.image_size:,} bytes ({self.image_size / 1048576:.2f} MiB); '
                f'preferred base={self.image_base:#010x}; relocations=present; ASLR=enabled')
