"""Load the built Windows x86 source DLL into CS:GO, or inspect its startup state."""
import argparse
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import struct
import sys
import time

# Embedded Python's ._pth mode may omit the directory containing this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pe_image import PEImage

# File validation must also work on a build host without Windows or pip.
k = c.WinDLL('kernel32', use_last_error=True) if sys.platform == 'win32' else None

LOAD_FLAGS = 0x00000100 | 0x00001000  # DLL_LOAD_DIR | DEFAULT_DIRS.
LOAD_CONTEXT = struct.Struct('<7I')
LOAD_COMPLETE = 0x31444c53  # 'SLD1'. Written only after the result is complete.

# DWORD WINAPI worker(void *context), x86 stdcall. The context contains:
# LoadLibraryExW, GetLastError, path, flags, module, error, completion marker.
# No CRT or other API runs between a failed LoadLibraryExW and GetLastError.
# Code and mutable context live in separate allocations: this code becomes RX,
# while the context stays RW. Neither allocation is ever executable+writable.
LOAD_WORKER_X86 = (
    b'\x53'                  # push ebx
    b'\x8b\x5c\x24\x08'      # mov ebx, [esp+8] -- context argument
    b'\xff\x73\x0c'          # push [ebx+12] -- flags
    b'\x6a\x00'              # push 0 -- reserved hFile
    b'\xff\x73\x08'          # push [ebx+8] -- UTF-16 path
    b'\xff\x13'              # call [ebx] -- LoadLibraryExW (pops 12 bytes)
    b'\x89\x43\x10'          # mov [ebx+16], eax -- HMODULE
    b'\x85\xc0'              # test eax, eax
    b'\x75\x06'              # jnz complete -- success has error=0
    b'\xff\x53\x04'          # call [ebx+4] -- same-thread GetLastError
    b'\x89\x43\x14'          # mov [ebx+20], eax -- original Win32 error
    b'\xc7\x43\x18' + struct.pack('<I', LOAD_COMPLETE) +
    b'\x31\xc0'              # xor eax, eax -- worker returned normally
    b'\x5b'                  # pop ebx
    b'\xc2\x04\x00'          # ret 4 -- release the context argument
)


class ModuleEntry(c.Structure):
    _fields_ = [('size', w.DWORD), ('id', w.DWORD), ('pid', w.DWORD),
                ('global_usage', w.DWORD), ('process_usage', w.DWORD),
                ('base', c.c_void_p), ('image_size', w.DWORD), ('module', c.c_void_p),
                ('name', w.WCHAR * 256), ('path', w.WCHAR * 260)]


def declare(name, result, *arguments):
    if k is None:
        return None
    function = getattr(k, name)
    function.restype, function.argtypes = result, arguments
    return function


snapshot = declare('CreateToolhelp32Snapshot', w.HANDLE, w.DWORD, w.DWORD)
module_first = declare('Module32FirstW', w.BOOL, w.HANDLE, c.POINTER(ModuleEntry))
module_next = declare('Module32NextW', w.BOOL, w.HANDLE, c.POINTER(ModuleEntry))
close = declare('CloseHandle', w.BOOL, w.HANDLE)
open_process = declare('OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
query_path = declare('QueryFullProcessImageNameW', w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD))
read_memory = declare('ReadProcessMemory', w.BOOL, w.HANDLE, c.c_void_p, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t))
write_memory = declare('WriteProcessMemory', w.BOOL, w.HANDLE, c.c_void_p, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t))
allocate = declare('VirtualAllocEx', c.c_void_p, w.HANDLE, c.c_void_p, c.c_size_t, w.DWORD, w.DWORD)
protect = declare('VirtualProtectEx', w.BOOL, w.HANDLE, c.c_void_p, c.c_size_t, w.DWORD, c.POINTER(w.DWORD))
flush_code = declare('FlushInstructionCache', w.BOOL, w.HANDLE, c.c_void_p, c.c_size_t)
release = declare('VirtualFreeEx', w.BOOL, w.HANDLE, c.c_void_p, c.c_size_t, w.DWORD)
thread = declare('CreateRemoteThread', w.HANDLE, w.HANDLE, c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p, w.DWORD, c.POINTER(w.DWORD))
wait = declare('WaitForSingleObject', w.DWORD, w.HANDLE, w.DWORD)
exit_code = declare('GetExitCodeThread', w.BOOL, w.HANDLE, c.POINTER(w.DWORD))
is_wow64_process2 = (declare('IsWow64Process2', w.BOOL, w.HANDLE,
                            c.POINTER(w.WORD), c.POINTER(w.WORD))
                    if k is not None and hasattr(k, 'IsWow64Process2') else None)


def require_windows():
    if k is None:
        raise RuntimeError('Process loading/inspection requires Windows. File validation (--check) is portable.')


def windows_error(operation, error=None):
    if error is None:
        error = c.get_last_error()
    message = c.FormatError(error).strip()
    hints = {
        5: 'The process denied access. Check that the game and loader use the same Windows user and permission level.',
        8: 'The target could not satisfy this allocation. Restart the game and inspect the reported DLL SizeOfImage.',
        14: 'The target has insufficient memory. Restart the game and check memory/commit usage.',
        87: 'An argument or the target process is invalid. Verify the selected process and x86 DLL.',
        126: 'The target could not find or load the DLL or one of its dependencies. Review the direct import list and dependency files.',
        127: 'A required entry point was not found. A dependency may be an incompatible version.',
        193: 'Windows rejected the binary format. Check the x86 architecture of the DLL and its dependencies.',
        299: 'Only part of the target could be read. Check the target architecture and whether the game is exiting.',
        487: 'The requested virtual address is unavailable. This loader requests a system-chosen address.',
        577: 'Windows rejected the image integrity or signature. No policy changes or bypass are attempted.',
        1114: 'A DLL initialization routine failed. Inspect the startup log; the failed routine may belong to a dependency.',
        1455: 'Windows commit limit was reached. Check available memory and page-file capacity.',
    }
    detail = f'{operation}: Win32 {error} ({error:#010x}): {message}'
    if error in hints:
        detail += ' ' + hints[error]
    return OSError(error, detail)


def checked(value, operation):
    if not value:
        raise windows_error(operation)
    return value


def modules(pid):
    require_windows()
    for attempt in range(8):
        handle = snapshot(0x18, pid)
        if handle != c.c_void_p(-1).value:
            break
        error = c.get_last_error()
        if error != 24 or attempt == 7:  # ERROR_BAD_LENGTH: module list changed.
            raise windows_error('Module snapshot', error)
        time.sleep(0.02)
    try:
        entry = ModuleEntry()
        entry.size = c.sizeof(entry)
        result = {}
        okay = module_first(handle, c.byref(entry))
        while okay:
            result[entry.name.lower()] = (entry.base, entry.image_size, entry.path)
            okay = module_next(handle, c.byref(entry))
        error = c.get_last_error()
        if error != 18:  # ERROR_NO_MORE_FILES is the successful end of enumeration.
            raise windows_error('Module enumeration', error)
        return result
    finally:
        close(handle)


class Process:
    def __init__(self, pid, writable):
        require_windows()
        self.pid = pid
        self.handle = checked(open_process(0x410 | (0x2a if writable else 0), False, pid), 'OpenProcess')
        try:
            path = c.create_unicode_buffer(32768)
            size = w.DWORD(len(path))
            checked(query_path(self.handle, 0, path, c.byref(size)), 'QueryFullProcessImageNameW')
            if Path(path.value).name.lower() != 'csgo.exe':
                raise ValueError('Only csgo.exe is supported')
            self.path = path.value
            if is_wow64_process2 is not None:
                process_machine, native_machine = w.WORD(), w.WORD()
                checked(is_wow64_process2(self.handle, c.byref(process_machine), c.byref(native_machine)),
                        'IsWow64Process2')
                machine = process_machine.value or native_machine.value
                if machine != 0x14c:
                    raise ValueError(f'Target must be 32-bit csgo.exe; detected machine {machine:#06x}')
            else:
                # Older Windows: inspect the executable header without loading it.
                PEImage.from_path(self.path)
        except Exception:
            close(self.handle)
            raise

    def read(self, address, size):
        buffer = c.create_string_buffer(size)
        count = c.c_size_t()
        checked(read_memory(self.handle, address, buffer, size, c.byref(count)), 'ReadProcessMemory')
        if count.value != size:
            raise RuntimeError('Partial process read')
        return buffer.raw

    def write(self, address, data, operation):
        count = c.c_size_t()
        checked(write_memory(self.handle, address, data, len(data), c.byref(count)), operation)
        if count.value != len(data):
            raise RuntimeError(f'{operation}: partial write ({count.value}/{len(data)} bytes)')

    def export(self, all_modules, module, name, depth=0):
        if depth > 8:
            raise RuntimeError('Export forwarding cycle')
        if module.lower() not in all_modules:
            raise RuntimeError(f'Required Windows module is absent from the target: {module}')
        base, size, _ = all_modules[module.lower()]
        dos = self.read(base, 64)
        nt = struct.unpack_from('<I', dos, 60)[0]
        header = self.read(base + nt, 0x80)
        if header[:4] != b'PE\0\0' or struct.unpack_from('<H', header, 24)[0] != 0x10b:
            raise RuntimeError('LoadLibrary target module is not PE32')
        rva, extent = struct.unpack_from('<II', header, 0x78)
        directory = struct.unpack('<IIHHIIIIIII', self.read(base + rva, 40))
        function_count, name_count, functions, names, ordinals = directory[6:]
        if max(function_count, name_count) > 65536:
            raise RuntimeError('Invalid export count')
        name_rvas = struct.unpack('<' + 'I' * name_count, self.read(base + names, name_count * 4))
        for index, name_rva in enumerate(name_rvas):
            current = self.read(base + name_rva, min(128, size - name_rva)).split(b'\0', 1)[0]
            if current.decode('ascii') != name:
                continue
            ordinal = struct.unpack('<H', self.read(base + ordinals + index * 2, 2))[0]
            if ordinal >= function_count:
                raise RuntimeError('Invalid export ordinal')
            function = struct.unpack('<I', self.read(base + functions + ordinal * 4, 4))[0]
            if rva <= function < rva + extent:
                forwarded = self.read(base + function, 128).split(b'\0', 1)[0].decode('ascii')
                target, symbol = forwarded.rsplit('.', 1)
                return self.export(all_modules, target.lower() + '.dll', symbol, depth + 1)
            if not 0 < function < size:
                raise RuntimeError('Export exceeds target module')
            return base + function
        raise RuntimeError(f'Missing {module}!{name}')

    def load(self, dll):
        all_modules = modules(self.pid)
        if dll.name.lower() in all_modules:
            raise RuntimeError('The source DLL is already loaded; inspect it instead of acquiring another reference')
        for required in ('client.dll', 'engine.dll', 'serverbrowser.dll', 'gameoverlayrenderer.dll'):
            if required not in all_modules:
                raise RuntimeError(f'Game startup is not ready: {required} is absent')
        entry = self.export(all_modules, 'kernel32.dll', 'LoadLibraryExW')
        get_error = self.export(all_modules, 'kernel32.dll', 'GetLastError')
        path = (str(dll) + '\0').encode('utf-16le')
        print(f'Loading through Windows LoadLibraryExW; dependency search flags={LOAD_FLAGS:#06x}; '
              'same-thread Windows error capture enabled.', flush=True)
        print(f'DLL path={len(path)} bytes; result context={LOAD_CONTEXT.size} bytes; '
              f'worker code={len(LOAD_WORKER_X86)} bytes.', flush=True)
        remote_data = None
        remote_code = None
        worker = None
        completed = False
        try:
            data_size = LOAD_CONTEXT.size + len(path)
            remote_data = checked(allocate(self.handle, None, data_size, 0x3000, 0x04),
                                  f'VirtualAllocEx DLL path/result ({data_size} bytes, RW)')
            context = LOAD_CONTEXT.pack(entry, get_error, remote_data + LOAD_CONTEXT.size,
                                        LOAD_FLAGS, 0, 0, 0)
            self.write(remote_data, context + path, 'WriteProcessMemory DLL path/result')
            remote_code = checked(allocate(self.handle, None, len(LOAD_WORKER_X86), 0x3000, 0x04),
                                  f'VirtualAllocEx loader worker ({len(LOAD_WORKER_X86)} bytes, RW)')
            self.write(remote_code, LOAD_WORKER_X86, 'WriteProcessMemory loader worker')
            old_protection = w.DWORD()
            checked(protect(self.handle, remote_code, len(LOAD_WORKER_X86), 0x20, c.byref(old_protection)),
                    'VirtualProtectEx loader worker (RW to RX)')
            checked(flush_code(self.handle, remote_code, len(LOAD_WORKER_X86)),
                    'FlushInstructionCache loader worker')
            worker = checked(thread(self.handle, None, 0, remote_code, remote_data, 0, None),
                             'CreateRemoteThread Windows loader worker')
            result = wait(worker, 15000)
            if result == 0xffffffff:
                raise windows_error('WaitForSingleObject; both worker and path/result allocations retained because the worker may still be running')
            if result != 0:
                raise RuntimeError(f'Windows loader worker did not finish (wait={result:#x}); '
                                   'both worker and path/result allocations are retained. Restart the game before retrying.')
            completed = True
            code = w.DWORD()
            checked(exit_code(worker, c.byref(code)), 'GetExitCodeThread')
            result_context = LOAD_CONTEXT.unpack(self.read(remote_data, LOAD_CONTEXT.size))
            module, remote_error, marker = result_context[4:]
            if code.value != 0 or marker != LOAD_COMPLETE:
                raise RuntimeError(
                    f'Windows loader worker did not return a complete result '
                    f'(thread exit={code.value:#010x}, marker={marker:#010x}); '
                    'no remote error code is inferred.'
                )
            if not module:
                if remote_error:
                    raise windows_error('Target LoadLibraryExW (captured in the loading thread)', remote_error)
                raise RuntimeError('Target LoadLibraryExW returned NULL but supplied no Windows error code')
            if remote_error:
                raise RuntimeError('Windows loader worker reported inconsistent module/error results')
            print(f'LoadLibraryExW completed: module={module:#010x}', flush=True)
        finally:
            if completed or not worker:
                for region in (remote_code, remote_data):
                    if region and not release(self.handle, region, 0, 0x8000):
                        print(f'Cleanup warning: {windows_error("VirtualFreeEx loader allocation")}',
                              file=sys.stderr, flush=True)
            if worker:
                close(worker)


def diagnostic_rvas(dll):
    return PEImage.from_path(dll).source_diagnostics()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid', type=int, help='Target csgo.exe process ID (required unless --check)')
    parser.add_argument('--dll', type=Path,
                        default=Path(__file__).resolve().parents[1] / 'build/native-core-x86/bin/skeet_client.dll',
                        help='Built source DLL; defaults to build/native-core-x86/bin/skeet_client.dll')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--inspect', action='store_true', help='Read startup status without loading the DLL')
    mode.add_argument('--check', action='store_true', help='Validate the DLL without opening any game process')
    parser.add_argument('--reuse', action='store_true',
                        help='Inspect an already loaded source DLL instead of loading it twice')
    args = parser.parse_args()
    if not args.check and (args.pid is None or args.pid <= 0):
        parser.error('--pid must identify a running csgo.exe unless --check is used')
    dll = args.dll.resolve(strict=True)
    if not dll.is_file() or dll.name.lower() != 'skeet_client.dll':
        raise ValueError('Select the built skeet_client.dll')
    pe = PEImage.from_path(dll)
    state_rva, error_rva = pe.source_diagnostics()
    print(pe.summary(), flush=True)
    imports = pe.import_libraries()
    print('Direct imported DLLs: ' + (', '.join(imports) if imports else '(none)'), flush=True)
    if args.check:
        print(f'Validated Windows x86 source DLL: {dll}', flush=True)
        print(f'Diagnostic RVAs: status={state_rva:#x}, error={error_rva:#x}', flush=True)
        return 0
    require_windows()
    # Check the process architecture and existing modules with read-only rights
    # first. --reuse must not require write access when the DLL is already loaded.
    process = Process(args.pid, False)
    try:
        loaded = modules(args.pid).get(dll.name.lower())
        if loaded:
            if Path(loaded[2]).resolve() != dll:
                raise RuntimeError(f'A source DLL is already loaded from {loaded[2]}. Restart CS:GO to use {dll}.')
            if args.reuse:
                args.inspect = True
                print('Source DLL is already loaded. Inspecting it; restart CS:GO to use a newer build.', flush=True)
            elif not args.inspect:
                raise RuntimeError('The source DLL is already loaded; use --inspect or --reuse')
        elif args.inspect:
            raise RuntimeError('The source DLL is not loaded in this process')
        if not args.inspect:
            writable_process = Process(args.pid, True)
            close(process.handle)
            process = writable_process
        print(f'Target: {process.path}, PID={args.pid}', flush=True)
        if not args.inspect:
            process.load(dll)
        deadline = time.monotonic() + 30
        previous = None
        while True:
            loaded = modules(args.pid).get(dll.name.lower())
            if loaded is None:
                raise RuntimeError('The source DLL is no longer loaded in this process')
            base, _, loaded_path = loaded
            if Path(loaded_path).resolve() != dll:
                raise RuntimeError('The loaded module path differs from the requested source DLL')
            state = struct.unpack('<I', process.read(base + state_rva, 4))[0]
            if state != previous:
                print(f'Source status={state} (1=initializing, 2=ready, 3=startup failed, 4=cleanup failed, 5=stopping, 6=stopped)', flush=True)
                previous = state
            if state in (3, 4):
                print(process.read(base + error_rva, 4096).split(b'\0', 1)[0].decode('utf-8', 'replace'), flush=True)
                return 2
            if state != 1 or time.monotonic() >= deadline:
                if state == 2:
                    return 0
                print('Source initialization did not reach READY.', file=sys.stderr, flush=True)
                return 3
            time.sleep(0.25)
    finally:
        close(process.handle)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, struct.error) as error:
        print(f'Loader error: {error}', file=sys.stderr, flush=True)
        raise SystemExit(1)
