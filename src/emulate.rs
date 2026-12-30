//! Runs shellcode in a small machine of its own, to see what it does.
//!
//! Shellcode says little as bytes: it is often packed under a key that it takes off itself,
//! and it finds the functions of Windows by sums of their names, so that no name is in it.
//! Both are undone by running it. Nothing of the computer is used for that: the machine
//! here is a list of numbers for the registers and a few blocks of bytes for the memory, and
//! an instruction is carried out by changing them. A function of Windows is not called. The
//! machine has a list of loaded libraries as a 32-bit Windows process has one, with the
//! names of their functions, and a call to one is written down with its arguments and
//! answered with a number.
//!
//! The instructions of 32-bit x86 that shellcode is made of are known. At one that is not
//! known, or at memory that is not there, the run ends. So does a run of too many steps.

/// Where the bytes that are run are put.
const IMAGE: u32 = 0x0100_0000;
/// The most bytes that are put there.
const LARGEST_IMAGE: usize = 2 << 20;
/// Empty bytes after them, for code that writes past its end.
const AFTER_IMAGE: usize = 0x1_0000;
const STACK: u32 = 0x0010_0000;
const STACK_SIZE: usize = 0x4_0000;
/// The block with what Windows keeps for a thread and a process.
const SYSTEM: u32 = 0x7ffd_0000;
const SYSTEM_SIZE: usize = 0x1_0000;
const THREAD: u32 = SYSTEM + 0xe000;
const PROCESS: u32 = SYSTEM + 0xf000;
const LOADER: u32 = SYSTEM + 0x1000;
const ENTRIES: u32 = SYSTEM + 0x2000;
const NAMES: u32 = SYSTEM + 0x4000;
const TEXTS: u32 = SYSTEM + 0x8000;
/// Where the libraries are, one after the other.
const LIBRARIES: u32 = 0x7600_0000;
const LIBRARY_STEP: u32 = 0x10_0000;
/// Where functions are that were asked for by a name that is not in the lists.
const OTHER_FUNCTIONS: u32 = 0x7500_0000;
const HEAP: u32 = 0x0200_0000;
const LARGEST_HEAP: usize = 16 << 20;
/// The bytes that stand for one function.
const SLOT: u32 = 16;
/// The most calls that are written down.
const MOST_CALLS: usize = 64;
/// The longest text of an argument that is written down.
const LONGEST_TEXT: usize = 300;

const EAX: usize = 0;
const ECX: usize = 1;
const EDX: usize = 2;
const EBX: usize = 3;
const ESP: usize = 4;
const EBP: usize = 5;
const ESI: usize = 6;
const EDI: usize = 7;

/// A function of Windows: its library, its name and its arguments. An argument is `s` for
/// a text, `w` for a text of two bytes a character, `a` for a network address, `i` for a
/// number and `p` for anything else.
type Function = (&'static str, &'static str, &'static str);

/// The functions that the libraries of the machine have. Functions of `msvcrt.dll` leave
/// their arguments on the stack, all others take them off.
const FUNCTIONS: &[Function] = &[
    ("ntdll.dll", "NtAllocateVirtualMemory", "pppppp"),
    ("ntdll.dll", "NtProtectVirtualMemory", "ppppp"),
    ("ntdll.dll", "NtWriteVirtualMemory", "ppppp"),
    ("ntdll.dll", "RtlDecompressBuffer", "ippipp"),
    ("ntdll.dll", "RtlExitUserThread", "i"),
    ("ntdll.dll", "RtlMoveMemory", "ppi"),
    ("ntdll.dll", "RtlZeroMemory", "pi"),
    ("kernel32.dll", "CloseHandle", "p"),
    ("kernel32.dll", "CopyFileA", "ssi"),
    ("kernel32.dll", "CopyFileW", "wwi"),
    ("kernel32.dll", "CreateDirectoryA", "sp"),
    ("kernel32.dll", "CreateFileA", "siipiip"),
    ("kernel32.dll", "CreateFileMappingA", "ppiiis"),
    ("kernel32.dll", "CreateFileW", "wiipiip"),
    ("kernel32.dll", "CreateProcessA", "sspppipspp"),
    ("kernel32.dll", "CreateProcessW", "wwpppipwpp"),
    ("kernel32.dll", "CreateRemoteThread", "ppipppp"),
    ("kernel32.dll", "CreateThread", "pipppp"),
    ("kernel32.dll", "CreateToolhelp32Snapshot", "ii"),
    ("kernel32.dll", "DeleteFileA", "s"),
    ("kernel32.dll", "DeleteFileW", "w"),
    ("kernel32.dll", "ExitProcess", "i"),
    ("kernel32.dll", "ExitThread", "i"),
    ("kernel32.dll", "ExpandEnvironmentStringsA", "spi"),
    ("kernel32.dll", "ExpandEnvironmentStringsW", "wpi"),
    ("kernel32.dll", "FatalAppExitA", "is"),
    ("kernel32.dll", "FindFirstFileA", "sp"),
    ("kernel32.dll", "FreeLibrary", "p"),
    ("kernel32.dll", "GetCommandLineA", ""),
    ("kernel32.dll", "GetCommandLineW", ""),
    ("kernel32.dll", "GetCurrentProcess", ""),
    ("kernel32.dll", "GetCurrentProcessId", ""),
    ("kernel32.dll", "GetCurrentThread", ""),
    ("kernel32.dll", "GetCurrentThreadId", ""),
    ("kernel32.dll", "GetEnvironmentVariableA", "spi"),
    ("kernel32.dll", "GetEnvironmentVariableW", "wpi"),
    ("kernel32.dll", "GetFileAttributesA", "s"),
    ("kernel32.dll", "GetFileSize", "pp"),
    ("kernel32.dll", "GetLastError", ""),
    ("kernel32.dll", "GetModuleFileNameA", "ppi"),
    ("kernel32.dll", "GetModuleFileNameW", "ppi"),
    ("kernel32.dll", "GetModuleHandleA", "s"),
    ("kernel32.dll", "GetModuleHandleW", "w"),
    ("kernel32.dll", "GetProcAddress", "pp"),
    ("kernel32.dll", "GetProcessHeap", ""),
    ("kernel32.dll", "GetShortPathNameA", "spi"),
    ("kernel32.dll", "GetStartupInfoA", "p"),
    ("kernel32.dll", "GetSystemDirectoryA", "pi"),
    ("kernel32.dll", "GetSystemDirectoryW", "pi"),
    ("kernel32.dll", "GetTempFileNameA", "ssip"),
    ("kernel32.dll", "GetTempPathA", "ip"),
    ("kernel32.dll", "GetTempPathW", "ip"),
    ("kernel32.dll", "GetTickCount", ""),
    ("kernel32.dll", "GetVersion", ""),
    ("kernel32.dll", "GetVersionExA", "p"),
    ("kernel32.dll", "GetWindowsDirectoryA", "pi"),
    ("kernel32.dll", "GlobalAlloc", "ii"),
    ("kernel32.dll", "GlobalFree", "p"),
    ("kernel32.dll", "HeapAlloc", "pii"),
    ("kernel32.dll", "HeapCreate", "iii"),
    ("kernel32.dll", "HeapFree", "pip"),
    ("kernel32.dll", "IsDebuggerPresent", ""),
    ("kernel32.dll", "LoadLibraryA", "s"),
    ("kernel32.dll", "LoadLibraryExA", "spi"),
    ("kernel32.dll", "LoadLibraryExW", "wpi"),
    ("kernel32.dll", "LoadLibraryW", "w"),
    ("kernel32.dll", "LocalAlloc", "ii"),
    ("kernel32.dll", "LocalFree", "p"),
    ("kernel32.dll", "MapViewOfFile", "piiii"),
    ("kernel32.dll", "MoveFileA", "ss"),
    ("kernel32.dll", "MultiByteToWideChar", "iisipi"),
    ("kernel32.dll", "OpenProcess", "iii"),
    ("kernel32.dll", "Process32First", "pp"),
    ("kernel32.dll", "Process32Next", "pp"),
    ("kernel32.dll", "ReadFile", "ppipp"),
    ("kernel32.dll", "ReadProcessMemory", "pppip"),
    ("kernel32.dll", "ResumeThread", "p"),
    ("kernel32.dll", "SetCurrentDirectoryA", "s"),
    ("kernel32.dll", "SetEndOfFile", "p"),
    ("kernel32.dll", "SetErrorMode", "i"),
    ("kernel32.dll", "SetFileAttributesA", "si"),
    ("kernel32.dll", "SetFilePointer", "pipi"),
    ("kernel32.dll", "SetUnhandledExceptionFilter", "p"),
    ("kernel32.dll", "Sleep", "i"),
    ("kernel32.dll", "TerminateProcess", "pi"),
    ("kernel32.dll", "TerminateThread", "pi"),
    ("kernel32.dll", "UnmapViewOfFile", "p"),
    ("kernel32.dll", "VirtualAlloc", "piii"),
    ("kernel32.dll", "VirtualAllocEx", "ppiii"),
    ("kernel32.dll", "VirtualFree", "pii"),
    ("kernel32.dll", "VirtualProtect", "piip"),
    ("kernel32.dll", "VirtualProtectEx", "ppiip"),
    ("kernel32.dll", "WaitForSingleObject", "pi"),
    ("kernel32.dll", "WideCharToMultiByte", "iiwipipp"),
    ("kernel32.dll", "WinExec", "si"),
    ("kernel32.dll", "WriteFile", "ppipp"),
    ("kernel32.dll", "WriteProcessMemory", "pppip"),
    ("kernel32.dll", "_lclose", "p"),
    ("kernel32.dll", "_lcreat", "si"),
    ("kernel32.dll", "_lopen", "si"),
    ("kernel32.dll", "_lread", "ppi"),
    ("kernel32.dll", "_lwrite", "ppi"),
    ("kernel32.dll", "lstrcatA", "ps"),
    ("kernel32.dll", "lstrcpyA", "ps"),
    ("kernel32.dll", "lstrlenA", "s"),
    ("user32.dll", "FindWindowA", "ss"),
    ("user32.dll", "GetDesktopWindow", ""),
    ("user32.dll", "MessageBoxA", "pssi"),
    ("user32.dll", "MessageBoxW", "pwwi"),
    ("advapi32.dll", "RegCloseKey", "p"),
    ("advapi32.dll", "RegCreateKeyA", "psp"),
    ("advapi32.dll", "RegCreateKeyExA", "psipiippp"),
    ("advapi32.dll", "RegOpenKeyExA", "psiip"),
    ("advapi32.dll", "RegSetValueExA", "psiipi"),
    ("shell32.dll", "SHGetFolderPathA", "pippp"),
    ("shell32.dll", "SHGetSpecialFolderPathA", "ppii"),
    ("shell32.dll", "ShellExecuteA", "pssssi"),
    ("shell32.dll", "ShellExecuteExA", "p"),
    ("shell32.dll", "ShellExecuteW", "pwwwwi"),
    ("shlwapi.dll", "PathAppendA", "ps"),
    ("shlwapi.dll", "PathFileExistsA", "s"),
    ("urlmon.dll", "URLDownloadToCacheFileA", "pspiip"),
    ("urlmon.dll", "URLDownloadToFileA", "pssip"),
    ("urlmon.dll", "URLDownloadToFileW", "pwwip"),
    ("wininet.dll", "HttpOpenRequestA", "pssssppp"),
    ("wininet.dll", "HttpQueryInfoA", "pippp"),
    ("wininet.dll", "HttpSendRequestA", "psipi"),
    ("wininet.dll", "InternetCloseHandle", "p"),
    ("wininet.dll", "InternetConnectA", "psissiip"),
    ("wininet.dll", "InternetOpenA", "sissi"),
    ("wininet.dll", "InternetOpenUrlA", "pssiip"),
    ("wininet.dll", "InternetOpenW", "wiwwi"),
    ("wininet.dll", "InternetReadFile", "ppip"),
    ("wininet.dll", "InternetSetOptionA", "pipi"),
    ("winhttp.dll", "WinHttpConnect", "pwii"),
    ("winhttp.dll", "WinHttpOpen", "wiwwi"),
    ("winhttp.dll", "WinHttpOpenRequest", "pwwwwpi"),
    ("winhttp.dll", "WinHttpReadData", "ppip"),
    ("winhttp.dll", "WinHttpReceiveResponse", "pp"),
    ("winhttp.dll", "WinHttpSendRequest", "pwipiip"),
    ("ws2_32.dll", "WSASocketA", "iiippi"),
    ("ws2_32.dll", "WSAStartup", "ip"),
    ("ws2_32.dll", "accept", "ppp"),
    ("ws2_32.dll", "bind", "pai"),
    ("ws2_32.dll", "closesocket", "p"),
    ("ws2_32.dll", "connect", "pai"),
    ("ws2_32.dll", "gethostbyname", "s"),
    ("ws2_32.dll", "htons", "i"),
    ("ws2_32.dll", "inet_addr", "s"),
    ("ws2_32.dll", "listen", "pi"),
    ("ws2_32.dll", "recv", "ppii"),
    ("ws2_32.dll", "send", "ppii"),
    ("ws2_32.dll", "socket", "iii"),
    ("msvcrt.dll", "_execl", "ss"),
    ("msvcrt.dll", "exit", "i"),
    ("msvcrt.dll", "fclose", "p"),
    ("msvcrt.dll", "fopen", "ss"),
    ("msvcrt.dll", "free", "p"),
    ("msvcrt.dll", "fwrite", "piip"),
    ("msvcrt.dll", "malloc", "i"),
    ("msvcrt.dll", "memcpy", "ppi"),
    ("msvcrt.dll", "memset", "pii"),
    ("msvcrt.dll", "strcat", "ps"),
    ("msvcrt.dll", "strcpy", "ps"),
    ("msvcrt.dll", "strlen", "s"),
    ("msvcrt.dll", "system", "s"),
];

/// The libraries in the order in which a process has loaded them. The first two are in every
/// process; the others are found when they are asked for.
const LIBRARY_NAMES: &[&str] = &[
    "ntdll.dll",
    "kernel32.dll",
    "user32.dll",
    "advapi32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "urlmon.dll",
    "wininet.dll",
    "winhttp.dll",
    "ws2_32.dll",
    "msvcrt.dll",
];

/// Why a run ended.
#[derive(Debug, Clone, PartialEq)]
pub enum End {
    /// The code ended its process or thread.
    Left,
    /// The steps that a run may take were used up.
    Steps,
    /// An instruction that the machine does not know, with its first byte.
    Unknown(u8),
    /// Memory that is not there was read, written or run.
    Memory(u32),
    /// A division that cannot be done, a break, or a call into Windows that is not known.
    Stopped,
    /// So many calls were written down that more say nothing new.
    Calls,
}

/// What a run showed.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub end: End,
    pub steps: u64,
    /// The calls of functions of Windows, each as `Name(arguments)`.
    pub calls: Vec<String>,
    /// The texts among the arguments of the calls: addresses, commands, names of files.
    pub texts: Vec<String>,
    /// How many instructions were run from bytes that the code had written itself.
    pub ran_written: u64,
    /// How many bytes the code wrote into its own image.
    pub image_writes: u64,
    /// Whether the code read where Windows keeps the list of loaded libraries.
    pub read_libraries: bool,
    /// Whether the code read the names of the functions of a library.
    pub read_names: bool,
    /// The bytes that were run, as they are after the run.
    pub image: Vec<u8>,
}

struct Region {
    base: u32,
    bytes: Vec<u8>,
}

struct Library {
    name: &'static str,
    base: u32,
    /// Where in the library its functions are.
    code: u32,
    /// Where in the library the names of its functions are.
    names: (u32, u32),
    functions: Vec<&'static Function>,
}

struct Machine {
    registers: [u32; 8],
    at: u32,
    carry: bool,
    parity: bool,
    adjust: bool,
    zero: bool,
    sign: bool,
    overflow: bool,
    backwards: bool,
    regions: Vec<Region>,
    libraries: Vec<Library>,
    /// Names that were asked for and are in no list.
    others: Vec<String>,
    /// Which bytes of the image the code has written.
    written: Vec<bool>,
    ran_written: u64,
    /// How many bytes the code wrote into its own image (a decoder laying bare a payload).
    image_writes: u64,
    /// Where the last instruction for numbers with a point is.
    last_float: u32,
    steps: u64,
    most_steps: u64,
    calls: Vec<String>,
    texts: Vec<String>,
    read_libraries: bool,
    read_names: bool,
    heap_used: usize,
}

type Done<T> = Result<T, End>;

/// Where an operand is.
#[derive(Clone, Copy)]
enum Place {
    Register(usize),
    Memory(u32),
}

fn mask(size: u32) -> u32 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        _ => 0xffff_ffff,
    }
}

fn top(size: u32) -> u32 {
    1 << (size * 8 - 1)
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// The bytes of a library: a header as a program file has one, the list of its functions
/// by name, and the bytes that stand for the functions.
fn library_bytes(
    name: &str,
    base: u32,
    functions: &[&'static Function],
) -> (Vec<u8>, u32, (u32, u32)) {
    let count = functions.len();
    let directory = 0x200usize;
    let addresses = directory + 40;
    let name_places = addresses + 4 * count;
    let numbers = name_places + 4 * count;
    let mut texts = numbers + 2 * count;
    let texts_from = texts;
    let texts_length: usize = name.len()
        + 1
        + functions
            .iter()
            .map(|function| function.1.len() + 1)
            .sum::<usize>();
    let code = (texts + texts_length + 0xfff) & !0xfff;
    let size = code + count * SLOT as usize + 0x1000;
    let mut bytes = vec![0u8; size];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, 0x84, 0x14c);
    put16(&mut bytes, 0x98, 0x10b);
    put32(&mut bytes, 0x80 + 0x34, base);
    put32(&mut bytes, 0x80 + 0x50, size as u32);
    put32(&mut bytes, 0x80 + 0x74, 16);
    put32(&mut bytes, 0x80 + 0x78, directory as u32);
    put32(
        &mut bytes,
        0x80 + 0x7c,
        (texts + texts_length - directory) as u32,
    );
    put32(&mut bytes, directory + 0x0c, texts as u32);
    bytes[texts..texts + name.len()].copy_from_slice(name.as_bytes());
    texts += name.len() + 1;
    put32(&mut bytes, directory + 0x10, 1);
    put32(&mut bytes, directory + 0x14, count as u32);
    put32(&mut bytes, directory + 0x18, count as u32);
    put32(&mut bytes, directory + 0x1c, addresses as u32);
    put32(&mut bytes, directory + 0x20, name_places as u32);
    put32(&mut bytes, directory + 0x24, numbers as u32);
    for (number, function) in functions.iter().enumerate() {
        let place = code + number * SLOT as usize;
        put32(&mut bytes, addresses + 4 * number, place as u32);
        put32(&mut bytes, name_places + 4 * number, texts as u32);
        put16(&mut bytes, numbers + 2 * number, number as u16);
        bytes[texts..texts + function.1.len()].copy_from_slice(function.1.as_bytes());
        texts += function.1.len() + 1;
        // How a function of Windows starts, for code that looks before it calls
        bytes[place..place + 6].copy_from_slice(&[0x8b, 0xff, 0x55, 0x8b, 0xec, 0xc3]);
    }
    (bytes, code as u32, (texts_from as u32, texts as u32))
}

impl Machine {
    fn new(image: &[u8], start: usize, most_steps: u64) -> Machine {
        let image = &image[..image.len().min(LARGEST_IMAGE)];
        let mut image_bytes = image.to_vec();
        image_bytes.resize(image.len() + AFTER_IMAGE, 0);
        let mut regions = vec![
            Region {
                base: IMAGE,
                bytes: image_bytes,
            },
            Region {
                base: STACK,
                bytes: vec![0; STACK_SIZE],
            },
            Region {
                base: HEAP,
                bytes: Vec::new(),
            },
            Region {
                base: OTHER_FUNCTIONS,
                bytes: vec![0xc3; 0x1000],
            },
        ];
        let mut libraries = Vec::new();
        for (number, name) in LIBRARY_NAMES.iter().enumerate() {
            let mut functions: Vec<&'static Function> = FUNCTIONS
                .iter()
                .filter(|function| function.0 == *name)
                .collect();
            functions.sort_by_key(|function| function.1);
            let base = LIBRARIES + number as u32 * LIBRARY_STEP;
            let (bytes, code, names) = library_bytes(name, base, &functions);
            regions.push(Region { base, bytes });
            libraries.push(Library {
                name,
                base,
                code,
                names,
                functions,
            });
        }

        // What Windows keeps for the thread and the process, and the list of what is loaded:
        // the program first, then the libraries that every process has
        let mut system = vec![0u8; SYSTEM_SIZE];
        let thread = (THREAD - SYSTEM) as usize;
        put32(&mut system, thread, 0xffff_ffff);
        put32(&mut system, thread + 4, STACK + STACK_SIZE as u32);
        put32(&mut system, thread + 8, STACK);
        put32(&mut system, thread + 0x18, THREAD);
        put32(&mut system, thread + 0x30, PROCESS);
        let process = (PROCESS - SYSTEM) as usize;
        put32(&mut system, process + 8, 0x0040_0000);
        put32(&mut system, process + 0x0c, LOADER);
        let loaded: Vec<(&str, u32, u32)> = [("WINWORD.EXE", 0x0040_0000, 0x1000)]
            .into_iter()
            .chain(
                libraries
                    .iter()
                    .take(2)
                    .map(|library| (library.name, library.base, LIBRARY_STEP)),
            )
            .collect();
        let mut text_at = (NAMES - SYSTEM) as usize;
        for (number, (name, base, size)) in loaded.iter().enumerate() {
            let entry = (ENTRIES - SYSTEM) as usize + number * 0x100;
            put32(&mut system, entry + 0x18, *base);
            put32(&mut system, entry + 0x1c, base + 0x1000);
            put32(&mut system, entry + 0x20, *size);
            let full = format!("C:\\Windows\\System32\\{name}");
            for (field, text) in [(0x24, full.as_str()), (0x2c, name)] {
                let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
                put16(&mut system, entry + field, wide.len() as u16);
                put16(&mut system, entry + field + 2, wide.len() as u16 + 2);
                put32(&mut system, entry + field + 4, SYSTEM + text_at as u32);
                system[text_at..text_at + wide.len()].copy_from_slice(&wide);
                text_at += wide.len() + 2;
            }
        }
        // The three lists of the loader. Each is a ring through the entries and the head
        let ring = |system: &mut Vec<u8>, head: u32, field: u32, order: &[usize]| {
            let mut places: Vec<u32> = vec![head];
            places.extend(
                order
                    .iter()
                    .map(|number| ENTRIES + *number as u32 * 0x100 + field),
            );
            for (at, place) in places.iter().enumerate() {
                let next = places[(at + 1) % places.len()];
                let before = places[(at + places.len() - 1) % places.len()];
                let place = (*place - SYSTEM) as usize;
                put32(system, place, next);
                put32(system, place + 4, before);
            }
        };
        ring(&mut system, LOADER + 0x0c, 0x00, &[0, 1, 2]);
        ring(&mut system, LOADER + 0x14, 0x08, &[0, 1, 2]);
        ring(&mut system, LOADER + 0x1c, 0x10, &[1, 2]);
        // Texts that functions give back
        let texts = (TEXTS - SYSTEM) as usize;
        system[texts..texts + 11].copy_from_slice(b"winword.exe");
        regions.push(Region {
            base: SYSTEM,
            bytes: system,
        });

        let mut registers = [0u32; 8];
        registers[ESP] = STACK + STACK_SIZE as u32 - 0x2000;
        registers[EBP] = registers[ESP] + 0x100;
        let start = IMAGE + start.min(image.len()) as u32;
        // Code that is jumped to through a register finds its own address there
        for register in [EAX, ECX, EDX, EBX, ESI, EDI] {
            registers[register] = start;
        }
        Machine {
            registers,
            at: start,
            carry: false,
            parity: false,
            adjust: false,
            zero: false,
            sign: false,
            overflow: false,
            backwards: false,
            regions,
            libraries,
            others: Vec::new(),
            written: vec![false; image.len() + AFTER_IMAGE],
            ran_written: 0,
            image_writes: 0,
            last_float: 0,
            steps: 0,
            most_steps,
            calls: Vec::new(),
            texts: Vec::new(),
            read_libraries: false,
            read_names: false,
            heap_used: 0,
        }
    }

    // ---- memory ----

    fn region(&self, address: u32) -> Option<usize> {
        self.regions.iter().position(|region| {
            address >= region.base && ((address - region.base) as usize) < region.bytes.len()
        })
    }

    fn read8(&mut self, address: u32) -> Done<u32> {
        let region = self.region(address).ok_or(End::Memory(address))?;
        let region = &self.regions[region];
        let offset = address - region.base;
        let value = region.bytes[offset as usize] as u32;
        if region.base == SYSTEM {
            self.read_libraries |= (LOADER..NAMES).contains(&address);
        } else if region.base >= LIBRARIES {
            let library = &self.libraries[((region.base - LIBRARIES) / LIBRARY_STEP) as usize];
            self.read_names |= offset >= library.names.0 && offset < library.names.1;
        }
        Ok(value)
    }

    fn read(&mut self, address: u32, size: u32) -> Done<u32> {
        let mut value = 0;
        for byte in 0..size {
            value |= self.read8(address.wrapping_add(byte))? << (8 * byte);
        }
        Ok(value)
    }

    fn write8(&mut self, address: u32, value: u32) -> Done<()> {
        let region = self.region(address).ok_or(End::Memory(address))?;
        let region = &mut self.regions[region];
        // The libraries and what Windows keeps are not written to
        if region.base >= OTHER_FUNCTIONS {
            return Err(End::Memory(address));
        }
        let offset = (address - region.base) as usize;
        region.bytes[offset] = value as u8;
        if region.base == IMAGE {
            self.written[offset] = true;
            self.image_writes += 1;
        }
        Ok(())
    }

    fn write(&mut self, address: u32, value: u32, size: u32) -> Done<()> {
        for byte in 0..size {
            self.write8(address.wrapping_add(byte), value >> (8 * byte))?;
        }
        Ok(())
    }

    fn next8(&mut self) -> Done<u32> {
        let value = self.read8(self.at)?;
        self.at = self.at.wrapping_add(1);
        Ok(value)
    }

    fn next(&mut self, size: u32) -> Done<u32> {
        let value = self.read(self.at, size)?;
        self.at = self.at.wrapping_add(size);
        Ok(value)
    }

    /// The next number of `size` bytes, with its sign carried up.
    fn next_signed(&mut self, size: u32) -> Done<u32> {
        let value = self.next(size)?;
        Ok(match size {
            1 => value as u8 as i8 as i32 as u32,
            2 => value as u16 as i16 as i32 as u32,
            _ => value,
        })
    }

    fn push(&mut self, value: u32) -> Done<()> {
        self.registers[ESP] = self.registers[ESP].wrapping_sub(4);
        self.write(self.registers[ESP], value, 4)
    }

    fn pop(&mut self) -> Done<u32> {
        let value = self.read(self.registers[ESP], 4)?;
        self.registers[ESP] = self.registers[ESP].wrapping_add(4);
        Ok(value)
    }

    /// Room for `size` bytes, empty. Zero if there is no more room.
    fn room(&mut self, size: u32) -> u32 {
        let size = ((size.max(16) as usize) + 15) & !15;
        if size > LARGEST_HEAP - self.heap_used {
            return 0;
        }
        let address = HEAP + self.heap_used as u32;
        self.heap_used += size;
        let heap = self
            .regions
            .iter_mut()
            .find(|region| region.base == HEAP)
            .expect("the heap is a region");
        heap.bytes.resize(self.heap_used, 0);
        address
    }

    // ---- operands ----

    fn register(&self, number: usize, size: u32) -> u32 {
        match size {
            1 if number >= 4 => (self.registers[number - 4] >> 8) & 0xff,
            1 => self.registers[number] & 0xff,
            2 => self.registers[number] & 0xffff,
            _ => self.registers[number],
        }
    }

    fn set_register(&mut self, number: usize, value: u32, size: u32) {
        match size {
            1 if number >= 4 => {
                let register = &mut self.registers[number - 4];
                *register = (*register & !0xff00) | ((value & 0xff) << 8);
            }
            1 => self.registers[number] = (self.registers[number] & !0xff) | (value & 0xff),
            2 => self.registers[number] = (self.registers[number] & !0xffff) | (value & 0xffff),
            _ => self.registers[number] = value,
        }
    }

    fn get(&mut self, place: Place, size: u32) -> Done<u32> {
        match place {
            Place::Register(number) => Ok(self.register(number, size)),
            Place::Memory(address) => self.read(address, size),
        }
    }

    fn set(&mut self, place: Place, value: u32, size: u32) -> Done<()> {
        match place {
            Place::Register(number) => {
                self.set_register(number, value, size);
                Ok(())
            }
            Place::Memory(address) => self.write(address, value & mask(size), size),
        }
    }

    /// Reads the byte that names the operands of an instruction, and what belongs to it: the
    /// number of a register, and a register or a place in memory.
    fn operands(&mut self, segment: u32) -> Done<(usize, Place)> {
        let byte = self.next8()?;
        let (kind, register, low) = (byte >> 6, ((byte >> 3) & 7) as usize, (byte & 7) as usize);
        if kind == 3 {
            return Ok((register, Place::Register(low)));
        }
        let mut address = 0u32;
        if low == 4 {
            let scaled = self.next8()?;
            let (scale, index, base) = (
                scaled >> 6,
                ((scaled >> 3) & 7) as usize,
                (scaled & 7) as usize,
            );
            if index != 4 {
                address = self.registers[index] << scale;
            }
            if base == 5 && kind == 0 {
                address = address.wrapping_add(self.next(4)?);
            } else {
                address = address.wrapping_add(self.registers[base]);
            }
        } else if low == 5 && kind == 0 {
            address = self.next(4)?;
        } else {
            address = self.registers[low];
        }
        match kind {
            1 => address = address.wrapping_add(self.next_signed(1)?),
            2 => address = address.wrapping_add(self.next(4)?),
            _ => {}
        }
        Ok((register, Place::Memory(address.wrapping_add(segment))))
    }

    // ---- arithmetic ----

    fn result(&mut self, value: u32, size: u32) {
        let value = value & mask(size);
        self.zero = value == 0;
        self.sign = value & top(size) != 0;
        self.parity = (value as u8).count_ones().is_multiple_of(2);
    }

    fn logic(&mut self, value: u32, size: u32) -> u32 {
        self.carry = false;
        self.overflow = false;
        self.adjust = false;
        self.result(value, size);
        value & mask(size)
    }

    fn add(&mut self, one: u32, other: u32, carry: bool, size: u32) -> u32 {
        let wide = one as u64 + other as u64 + carry as u64;
        let value = wide as u32 & mask(size);
        self.carry = wide > mask(size) as u64;
        self.overflow = (one ^ value) & (other ^ value) & top(size) != 0;
        self.adjust = (one ^ other ^ value) & 0x10 != 0;
        self.result(value, size);
        value
    }

    fn subtract(&mut self, one: u32, other: u32, borrow: bool, size: u32) -> u32 {
        let value = one.wrapping_sub(other).wrapping_sub(borrow as u32) & mask(size);
        self.carry = (one as u64) < other as u64 + borrow as u64;
        self.overflow = (one ^ other) & (one ^ value) & top(size) != 0;
        self.adjust = (one ^ other ^ value) & 0x10 != 0;
        self.result(value, size);
        value
    }

    /// One of the eight operations that share their form: add, or, adc, sbb, and, sub, xor, cmp.
    /// `None`: nothing is stored.
    fn operation(&mut self, which: usize, one: u32, other: u32, size: u32) -> Option<u32> {
        let (one, other) = (one & mask(size), other & mask(size));
        match which {
            0 => Some(self.add(one, other, false, size)),
            1 => Some(self.logic(one | other, size)),
            2 => Some(self.add(one, other, self.carry, size)),
            3 => Some(self.subtract(one, other, self.carry, size)),
            4 => Some(self.logic(one & other, size)),
            5 => Some(self.subtract(one, other, false, size)),
            6 => Some(self.logic(one ^ other, size)),
            _ => {
                self.subtract(one, other, false, size);
                None
            }
        }
    }

    /// A shift or a turn: rol, ror, rcl, rcr, shl, shr, shl, sar.
    fn shift(&mut self, which: usize, value: u32, count: u32, size: u32) -> u32 {
        let bits = size * 8;
        let count = count & 0x1f;
        let value = value & mask(size);
        if count == 0 {
            return value;
        }
        match which {
            0 => {
                let by = count % bits;
                let turned =
                    ((value << by) | (value.checked_shr(bits - by).unwrap_or(0))) & mask(size);
                let turned = if by == 0 { value } else { turned };
                self.carry = turned & 1 != 0;
                self.overflow = (turned & top(size) != 0) != self.carry;
                turned
            }
            1 => {
                let by = count % bits;
                let turned =
                    ((value >> by) | (value.checked_shl(bits - by).unwrap_or(0))) & mask(size);
                let turned = if by == 0 { value } else { turned };
                self.carry = turned & top(size) != 0;
                self.overflow = self.carry != (turned & (top(size) >> 1) != 0);
                turned
            }
            2 | 3 => {
                // Through the carry, one place at a time
                let mut value = value;
                for _ in 0..count % (bits + 1) {
                    if which == 2 {
                        let out = value & top(size) != 0;
                        value = ((value << 1) | self.carry as u32) & mask(size);
                        self.carry = out;
                    } else {
                        let out = value & 1 != 0;
                        value = (value >> 1) | if self.carry { top(size) } else { 0 };
                        self.carry = out;
                    }
                }
                self.overflow = match which {
                    2 => (value & top(size) != 0) != self.carry,
                    _ => (value & top(size) != 0) != (value & (top(size) >> 1) != 0),
                };
                value
            }
            4 | 6 => {
                let wide = (value as u64) << count;
                let shifted = wide as u32 & mask(size);
                self.carry = (wide >> bits) & 1 != 0;
                self.overflow = (shifted & top(size) != 0) != self.carry;
                self.adjust = false;
                self.result(shifted, size);
                shifted
            }
            5 => {
                self.carry = ((value as u64) >> (count - 1)) & 1 != 0;
                let shifted = ((value as u64) >> count) as u32;
                self.overflow = value & top(size) != 0;
                self.adjust = false;
                self.result(shifted, size);
                shifted
            }
            _ => {
                let signed = match size {
                    1 => value as u8 as i8 as i64,
                    2 => value as u16 as i16 as i64,
                    _ => value as i32 as i64,
                };
                self.carry = (signed >> (count - 1)) & 1 != 0;
                let shifted = (signed >> count) as u32 & mask(size);
                self.overflow = false;
                self.adjust = false;
                self.result(shifted, size);
                shifted
            }
        }
    }

    /// Whether one of the sixteen conditions holds.
    fn holds(&self, condition: u32) -> bool {
        let holds = match condition >> 1 {
            0 => self.overflow,
            1 => self.carry,
            2 => self.zero,
            3 => self.carry || self.zero,
            4 => self.sign,
            5 => self.parity,
            6 => self.sign != self.overflow,
            _ => self.zero || self.sign != self.overflow,
        };
        holds != (condition & 1 == 1)
    }

    fn flags(&self) -> u32 {
        2 | self.carry as u32
            | (self.parity as u32) << 2
            | (self.adjust as u32) << 4
            | (self.zero as u32) << 6
            | (self.sign as u32) << 7
            | 1 << 9
            | (self.backwards as u32) << 10
            | (self.overflow as u32) << 11
    }

    fn set_flags(&mut self, flags: u32) {
        self.carry = flags & 1 != 0;
        self.parity = flags & 4 != 0;
        self.adjust = flags & 0x10 != 0;
        self.zero = flags & 0x40 != 0;
        self.sign = flags & 0x80 != 0;
        self.backwards = flags & 0x400 != 0;
        self.overflow = flags & 0x800 != 0;
    }

    fn signed(value: u32, size: u32) -> i64 {
        match size {
            1 => value as u8 as i8 as i64,
            2 => value as u16 as i16 as i64,
            _ => value as i32 as i64,
        }
    }

    // ---- one instruction ----

    fn step(&mut self) -> Done<()> {
        // A function of Windows is reached: it is not run
        if self.at >= OTHER_FUNCTIONS && self.at < SYSTEM {
            return self.call_of_windows();
        }
        let from = self.at;
        if from >= IMAGE {
            let offset = (from - IMAGE) as usize;
            if self.written.get(offset) == Some(&true) {
                self.ran_written += 1;
            }
        }
        let mut size = 4u32;
        let mut segment = 0u32;
        let mut repeat = 0u32;
        let code = loop {
            let byte = self.next8()?;
            match byte {
                0x66 => size = 2,
                0x64 => segment = THREAD,
                0x26 | 0x2e | 0x36 | 0x3e => {}
                0xf2 | 0xf3 => repeat = byte,
                0xf0 => {}
                // Other sizes of addresses, and the other thread block, are not known
                0x65 | 0x67 => return Err(End::Unknown(byte as u8)),
                _ => break byte,
            }
            if self.at.wrapping_sub(from) > 8 {
                return Err(End::Unknown(byte as u8));
            }
        };
        match code {
            // The eight operations, in their six forms
            0x00..=0x3f if code & 7 < 6 => {
                let which = (code >> 3) as usize;
                let width = if code & 1 == 0 { 1 } else { size };
                match code & 7 {
                    0 | 1 => {
                        let (register, place) = self.operands(segment)?;
                        let (one, other) =
                            (self.get(place, width)?, self.register(register, width));
                        if let Some(value) = self.operation(which, one, other, width) {
                            self.set(place, value, width)?;
                        }
                    }
                    2 | 3 => {
                        let (register, place) = self.operands(segment)?;
                        let (one, other) =
                            (self.register(register, width), self.get(place, width)?);
                        if let Some(value) = self.operation(which, one, other, width) {
                            self.set_register(register, value, width);
                        }
                    }
                    _ => {
                        let other = self.next(width)?;
                        let one = self.register(EAX, width);
                        if let Some(value) = self.operation(which, one, other, width) {
                            self.set_register(EAX, value, width);
                        }
                    }
                }
            }
            0x40..=0x4f => {
                let register = (code & 7) as usize;
                let carry = self.carry;
                let one = self.register(register, size);
                let value = match code < 0x48 {
                    true => self.add(one, 1, false, size),
                    false => self.subtract(one, 1, false, size),
                };
                self.carry = carry;
                self.set_register(register, value, size);
            }
            0x50..=0x57 => {
                let value = self.registers[(code & 7) as usize];
                self.push(value)?;
            }
            0x58..=0x5f => {
                let value = self.pop()?;
                self.registers[(code & 7) as usize] = value;
            }
            0x60 => {
                let all = self.registers;
                for value in all {
                    self.push(value)?;
                }
            }
            0x61 => {
                for register in (0..8).rev() {
                    let value = self.pop()?;
                    if register != ESP {
                        self.registers[register] = value;
                    }
                }
            }
            0x68 => {
                let value = self.next(4)?;
                self.push(value)?;
            }
            0x6a => {
                let value = self.next_signed(1)?;
                self.push(value)?;
            }
            0x69 | 0x6b => {
                let (register, place) = self.operands(segment)?;
                let one = self.get(place, size)?;
                let other = match code {
                    0x69 => self.next_signed(size)?,
                    _ => self.next_signed(1)?,
                };
                let value = self.multiplied(one, other, size);
                self.set_register(register, value, size);
            }
            0x70..=0x7f => {
                let by = self.next_signed(1)?;
                if self.holds(code & 0xf) {
                    self.at = self.at.wrapping_add(by);
                }
            }
            0x80..=0x83 => {
                let width = if code & 1 == 0 { 1 } else { size };
                let (which, place) = self.operands(segment)?;
                let other = match code {
                    0x81 => self.next(width)?,
                    _ => self.next_signed(1)?,
                };
                let one = self.get(place, width)?;
                if let Some(value) = self.operation(which, one, other, width) {
                    self.set(place, value, width)?;
                }
            }
            0x84 | 0x85 => {
                let width = if code == 0x84 { 1 } else { size };
                let (register, place) = self.operands(segment)?;
                let value = self.get(place, width)? & self.register(register, width);
                self.logic(value, width);
            }
            0x86 | 0x87 => {
                let width = if code == 0x86 { 1 } else { size };
                let (register, place) = self.operands(segment)?;
                let (one, other) = (self.get(place, width)?, self.register(register, width));
                self.set(place, other, width)?;
                self.set_register(register, one, width);
            }
            0x88 | 0x89 => {
                let width = if code == 0x88 { 1 } else { size };
                let (register, place) = self.operands(segment)?;
                let value = self.register(register, width);
                self.set(place, value, width)?;
            }
            0x8a | 0x8b => {
                let width = if code == 0x8a { 1 } else { size };
                let (register, place) = self.operands(segment)?;
                let value = self.get(place, width)?;
                self.set_register(register, value, width);
            }
            0x8d => {
                let (register, place) = self.operands(0)?;
                let Place::Memory(address) = place else {
                    return Err(End::Unknown(code as u8));
                };
                self.set_register(register, address, size);
            }
            0x8f => {
                let value = self.pop()?;
                let (_, place) = self.operands(segment)?;
                self.set(place, value, 4)?;
            }
            0x90 => {}
            0x91..=0x97 => {
                let register = (code & 7) as usize;
                let (one, other) = (self.register(EAX, size), self.register(register, size));
                self.set_register(EAX, other, size);
                self.set_register(register, one, size);
            }
            0x98 => match size {
                2 => {
                    let value = self.register(EAX, 1) as u8 as i8 as i16 as u16 as u32;
                    self.set_register(EAX, value, 2);
                }
                _ => self.registers[EAX] = self.registers[EAX] as u16 as i16 as i32 as u32,
            },
            0x99 => {
                self.registers[EDX] = if self.registers[EAX] & 0x8000_0000 != 0 {
                    0xffff_ffff
                } else {
                    0
                }
            }
            0x9b => {}
            0x9c => {
                let flags = self.flags();
                self.push(flags)?;
            }
            0x9d => {
                let flags = self.pop()?;
                self.set_flags(flags);
            }
            0x9e => {
                let high = self.register(4, 1);
                let kept = self.flags() & !0xd5;
                self.set_flags(kept | (high & 0xd5));
            }
            0x9f => {
                let flags = self.flags() & 0xff;
                self.set_register(4, flags, 1);
            }
            0xa0..=0xa3 => {
                let width = if code & 1 == 0 { 1 } else { size };
                let address = self.next(4)?.wrapping_add(segment);
                if code < 0xa2 {
                    let value = self.read(address, width)?;
                    self.set_register(EAX, value, width);
                } else {
                    let value = self.register(EAX, width);
                    self.write(address, value, width)?;
                }
            }
            0xa4..=0xa7 | 0xaa..=0xaf => {
                let width = if code & 1 == 0 { 1 } else { size };
                return self.text_instruction(code, width, repeat);
            }
            0xa8 | 0xa9 => {
                let width = if code == 0xa8 { 1 } else { size };
                let value = self.next(width)? & self.register(EAX, width);
                self.logic(value, width);
            }
            0xb0..=0xb7 => {
                let value = self.next8()?;
                self.set_register((code & 7) as usize, value, 1);
            }
            0xb8..=0xbf => {
                let value = self.next(size)?;
                self.set_register((code & 7) as usize, value, size);
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let width = if code & 1 == 0 { 1 } else { size };
                let (which, place) = self.operands(segment)?;
                let count = match code {
                    0xc0 | 0xc1 => self.next8()?,
                    0xd0 | 0xd1 => 1,
                    _ => self.register(ECX, 1),
                };
                let value = self.get(place, width)?;
                let value = self.shift(which, value, count, width);
                self.set(place, value, width)?;
            }
            0xc2 | 0xc3 => {
                let more = if code == 0xc2 { self.next(2)? } else { 0 };
                self.at = self.pop()?;
                self.registers[ESP] = self.registers[ESP].wrapping_add(more);
            }
            0xc6 | 0xc7 => {
                let width = if code == 0xc6 { 1 } else { size };
                let (_, place) = self.operands(segment)?;
                let value = self.next(width)?;
                self.set(place, value, width)?;
            }
            0xc9 => {
                self.registers[ESP] = self.registers[EBP];
                self.registers[EBP] = self.pop()?;
            }
            0xcc | 0xcd | 0xce | 0xf4 => return Err(End::Stopped),
            0xd6 => {
                let value = if self.carry { 0xff } else { 0 };
                self.set_register(EAX, value, 1);
            }
            0xd7 => {
                let address = self.registers[EBX]
                    .wrapping_add(self.register(EAX, 1))
                    .wrapping_add(segment);
                let value = self.read8(address)?;
                self.set_register(EAX, value, 1);
            }
            0xd8..=0xdf => self.float_instruction(code, from, segment)?,
            0xe0..=0xe2 => {
                let by = self.next_signed(1)?;
                self.registers[ECX] = self.registers[ECX].wrapping_sub(1);
                let goes = self.registers[ECX] != 0
                    && match code {
                        0xe0 => !self.zero,
                        0xe1 => self.zero,
                        _ => true,
                    };
                if goes {
                    self.at = self.at.wrapping_add(by);
                }
            }
            0xe3 => {
                let by = self.next_signed(1)?;
                if self.registers[ECX] == 0 {
                    self.at = self.at.wrapping_add(by);
                }
            }
            0xe8 => {
                let by = self.next(4)?;
                self.push(self.at)?;
                self.at = self.at.wrapping_add(by);
            }
            0xe9 => {
                let by = self.next(4)?;
                self.at = self.at.wrapping_add(by);
            }
            0xeb => {
                let by = self.next_signed(1)?;
                self.at = self.at.wrapping_add(by);
            }
            0xf5 => self.carry = !self.carry,
            0xf8 => self.carry = false,
            0xf9 => self.carry = true,
            0xfa | 0xfb => {}
            0xfc => self.backwards = false,
            0xfd => self.backwards = true,
            0xf6 | 0xf7 => {
                let width = if code == 0xf6 { 1 } else { size };
                let (which, place) = self.operands(segment)?;
                let value = self.get(place, width)?;
                match which {
                    0 | 1 => {
                        let other = self.next(width)?;
                        self.logic(value & other, width);
                    }
                    2 => self.set(place, !value, width)?,
                    3 => {
                        let negated = self.subtract(0, value, false, width);
                        self.set(place, negated, width)?;
                    }
                    4 | 5 => self.multiply_wide(value, width, which == 5),
                    _ => self.divide(value, width, which == 7)?,
                }
            }
            0xfe | 0xff => {
                let width = if code == 0xfe { 1 } else { size };
                let (which, place) = self.operands(segment)?;
                match which {
                    0 | 1 => {
                        let carry = self.carry;
                        let one = self.get(place, width)?;
                        let value = match which {
                            0 => self.add(one, 1, false, width),
                            _ => self.subtract(one, 1, false, width),
                        };
                        self.carry = carry;
                        self.set(place, value, width)?;
                    }
                    2 if code == 0xff => {
                        let to = self.get(place, 4)?;
                        self.push(self.at)?;
                        self.at = to;
                    }
                    4 if code == 0xff => self.at = self.get(place, 4)?,
                    6 if code == 0xff => {
                        let value = self.get(place, 4)?;
                        self.push(value)?;
                    }
                    _ => return Err(End::Unknown(code as u8)),
                }
            }
            0x0f => return self.second_table(size, segment),
            _ => return Err(End::Unknown(code as u8)),
        }
        Ok(())
    }

    fn multiplied(&mut self, one: u32, other: u32, size: u32) -> u32 {
        let wide = Self::signed(one, size) * Self::signed(other, size);
        let value = wide as u32 & mask(size);
        let fits = Self::signed(value, size) == wide;
        self.carry = !fits;
        self.overflow = !fits;
        value
    }

    fn multiply_wide(&mut self, value: u32, size: u32, signed: bool) {
        let one = self.register(EAX, size);
        let wide = match signed {
            true => (Self::signed(one, size) * Self::signed(value, size)) as u64,
            false => one as u64 * value as u64,
        };
        let bits = size * 8;
        let (low, high) = (wide as u32 & mask(size), (wide >> bits) as u32 & mask(size));
        match size {
            1 => self.set_register(EAX, wide as u32, 2),
            _ => {
                self.set_register(EAX, low, size);
                self.set_register(EDX, high, size);
            }
        }
        let plain = match signed {
            true => Self::signed(low, size) as u64 == wide,
            false => high == 0,
        };
        self.carry = !plain;
        self.overflow = !plain;
    }

    fn divide(&mut self, by: u32, size: u32, signed: bool) -> Done<()> {
        if by == 0 {
            return Err(End::Stopped);
        }
        let bits = size * 8;
        let whole: u64 = match size {
            1 => self.register(EAX, 2) as u64,
            _ => ((self.register(EDX, size) as u64) << bits) | self.register(EAX, size) as u64,
        };
        let (quotient, rest) = match signed {
            false => {
                let quotient = whole / by as u64;
                if quotient > mask(size) as u64 {
                    return Err(End::Stopped);
                }
                (quotient as u32, (whole % by as u64) as u32)
            }
            true => {
                let whole = match size {
                    1 => whole as u16 as i16 as i64,
                    2 => whole as u32 as i32 as i64,
                    _ => whole as i64,
                };
                let by = Self::signed(by, size);
                let quotient = whole.wrapping_div(by);
                if quotient != Self::signed(quotient as u32 & mask(size), size) {
                    return Err(End::Stopped);
                }
                (quotient as u32, whole.wrapping_rem(by) as u32)
            }
        };
        match size {
            1 => {
                self.set_register(EAX, quotient, 1);
                self.set_register(4, rest, 1);
            }
            _ => {
                self.set_register(EAX, quotient, size);
                self.set_register(EDX, rest, size);
            }
        }
        Ok(())
    }

    /// An instruction that goes through bytes one after the other: movs, cmps, stos, lods, scas.
    fn text_instruction(&mut self, code: u32, size: u32, repeat: u32) -> Done<()> {
        let by = if self.backwards {
            0u32.wrapping_sub(size)
        } else {
            size
        };
        loop {
            if repeat != 0 {
                if self.registers[ECX] == 0 {
                    break;
                }
                self.registers[ECX] -= 1;
                self.steps += 1;
                if self.steps > self.most_steps {
                    return Err(End::Steps);
                }
            }
            let (from, to) = (self.registers[ESI], self.registers[EDI]);
            let mut compared = false;
            match code & 0xfe {
                0xa4 => {
                    let value = self.read(from, size)?;
                    self.write(to, value, size)?;
                    self.registers[ESI] = from.wrapping_add(by);
                    self.registers[EDI] = to.wrapping_add(by);
                }
                0xa6 => {
                    let (one, other) = (self.read(from, size)?, self.read(to, size)?);
                    self.subtract(one, other, false, size);
                    self.registers[ESI] = from.wrapping_add(by);
                    self.registers[EDI] = to.wrapping_add(by);
                    compared = true;
                }
                0xaa => {
                    let value = self.register(EAX, size);
                    self.write(to, value, size)?;
                    self.registers[EDI] = to.wrapping_add(by);
                }
                0xac => {
                    let value = self.read(from, size)?;
                    self.set_register(EAX, value, size);
                    self.registers[ESI] = from.wrapping_add(by);
                }
                _ => {
                    let (one, other) = (self.register(EAX, size), self.read(to, size)?);
                    self.subtract(one, other, false, size);
                    self.registers[EDI] = to.wrapping_add(by);
                    compared = true;
                }
            }
            if repeat == 0 || (compared && self.zero != (repeat == 0xf3)) {
                break;
            }
        }
        Ok(())
    }

    /// An instruction for numbers with a point. The numbers are not kept: such an
    /// instruction is in shellcode so that its address can be asked for afterwards.
    fn float_instruction(&mut self, code: u32, from: u32, segment: u32) -> Done<()> {
        let (which, place) = self.operands(segment)?;
        match (code, which, place) {
            // The state is stored: the address of the last instruction is in it
            (0xd9, 6, Place::Memory(address)) => {
                for (offset, value) in [
                    (0, 0x037f),
                    (4, 0),
                    (8, 0xffff),
                    (12, self.last_float),
                    (16, 0),
                    (20, 0),
                    (24, 0),
                ] {
                    self.write(address.wrapping_add(offset), value, 4)?;
                }
            }
            (0xdd, 6, Place::Memory(address)) => {
                for offset in (0..108).step_by(4) {
                    let value = if offset == 12 { self.last_float } else { 0 };
                    self.write(address.wrapping_add(offset), value, 4)?;
                }
            }
            (0xd9, 7, Place::Memory(address)) => self.write(address, 0x037f, 2)?,
            (0xdd, 7, Place::Memory(address)) => self.write(address, 0, 2)?,
            (0xd9, 4 | 5, Place::Memory(_)) => {}
            (0xdf, 4, Place::Register(0)) => self.set_register(EAX, 0, 2),
            (0xdb, 4, Place::Register(_)) => {}
            // A number that is stored to memory is stored as nothing
            (0xd9 | 0xdb | 0xdd | 0xdf, 2 | 3, Place::Memory(address)) => {
                let width = match code {
                    0xd9 | 0xdb => 4,
                    0xdd => 8,
                    _ => 2,
                };
                for offset in 0..width {
                    self.write8(address.wrapping_add(offset), 0)?;
                }
                self.last_float = from;
            }
            _ => self.last_float = from,
        }
        Ok(())
    }

    /// The instructions whose first byte is 0x0f.
    fn second_table(&mut self, size: u32, segment: u32) -> Done<()> {
        let code = self.next8()?;
        match code {
            0x1f => {
                self.operands(segment)?;
            }
            0x31 => {
                self.registers[EAX] = 0x1234_5678u32.wrapping_add(self.steps as u32);
                self.registers[EDX] = 0x100;
            }
            0x40..=0x4f => {
                let (register, place) = self.operands(segment)?;
                let value = self.get(place, size)?;
                if self.holds(code & 0xf) {
                    self.set_register(register, value, size);
                }
            }
            0x80..=0x8f => {
                let by = self.next(4)?;
                if self.holds(code & 0xf) {
                    self.at = self.at.wrapping_add(by);
                }
            }
            0x90..=0x9f => {
                let (_, place) = self.operands(segment)?;
                let value = self.holds(code & 0xf) as u32;
                self.set(place, value, 1)?;
            }
            0xa2 => {
                // The name of a processor
                self.registers[EAX] = 0x0001_06a5;
                self.registers[EBX] = 0x756e_6547;
                self.registers[EDX] = 0x4965_6e69;
                self.registers[ECX] = 0x6c65_746e;
            }
            0xaf => {
                let (register, place) = self.operands(segment)?;
                let (one, other) = (self.register(register, size), self.get(place, size)?);
                let value = self.multiplied(one, other, size);
                self.set_register(register, value, size);
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let width = if code & 1 == 0 { 1 } else { 2 };
                let (register, place) = self.operands(segment)?;
                let value = self.get(place, width)?;
                let value = match code >= 0xbe {
                    true => Self::signed(value, width) as u32,
                    false => value,
                };
                self.set_register(register, value, size);
            }
            0xc8..=0xcf => {
                let register = (code & 7) as usize;
                self.registers[register] = self.registers[register].swap_bytes();
            }
            _ => return Err(End::Unknown(0x0f)),
        }
        Ok(())
    }

    // ---- Windows ----

    /// The text at an address, of one byte or two bytes a character, up to its end.
    fn text(&mut self, address: u32, wide: bool) -> String {
        let mut text = String::new();
        if address == 0 {
            return text;
        }
        let step = if wide { 2 } else { 1 };
        for number in 0..LONGEST_TEXT as u32 {
            let Ok(value) = self.read(address.wrapping_add(number * step), step) else {
                break;
            };
            if value == 0 {
                break;
            }
            match char::from_u32(value) {
                Some(character) if !character.is_control() => text.push(character),
                _ => text.push('.'),
            }
        }
        text
    }

    fn put_text(&mut self, address: u32, text: &str, wide: bool) -> u32 {
        let mut at = address;
        for byte in text.bytes().chain([0]) {
            let width = if wide { 2 } else { 1 };
            if self.write(at, byte as u32, width).is_err() {
                break;
            }
            at = at.wrapping_add(width);
        }
        text.len() as u32
    }

    /// The library with a name, as code names it: in any case, with or without its ending
    /// and its folder.
    fn library_named(&self, name: &str) -> Option<&Library> {
        let lower = name.to_ascii_lowercase();
        let short = lower.rsplit(['\\', '/']).next().unwrap_or("");
        let short = short.strip_suffix(".dll").unwrap_or(short);
        self.libraries
            .iter()
            .find(|library| library.name.strip_suffix(".dll") == Some(short))
    }

    /// The address of a function by its name, in the lists or made up for a name that is
    /// in none.
    fn function_named(&mut self, name: &str) -> u32 {
        for library in &self.libraries {
            if let Some(number) = library
                .functions
                .iter()
                .position(|function| function.1 == name)
            {
                return library.base + library.code + number as u32 * SLOT;
            }
        }
        if name.is_empty() || self.others.len() >= 0x1000 / SLOT as usize {
            return 0;
        }
        let number = match self.others.iter().position(|other| other == name) {
            Some(number) => number,
            None => {
                self.others.push(name.to_string());
                self.others.len() - 1
            }
        };
        OTHER_FUNCTIONS + number as u32 * SLOT
    }

    /// Writes down a call of a function of Windows and answers it.
    fn call_of_windows(&mut self) -> Done<()> {
        let back = self.pop()?;
        if self.at < LIBRARIES {
            let number = ((self.at - OTHER_FUNCTIONS) / SLOT) as usize;
            let name = self.others.get(number).cloned().unwrap_or_default();
            self.calls.push(format!("{name}(arguments not known)"));
            return Err(End::Stopped);
        }
        let library = ((self.at - LIBRARIES) / LIBRARY_STEP) as usize;
        let Some(library) = self.libraries.get(library) else {
            return Err(End::Memory(self.at));
        };
        let offset = self.at - library.base;
        let function = match offset >= library.code {
            true => library
                .functions
                .get(((offset - library.code) / SLOT) as usize)
                .copied(),
            false => None,
        };
        let Some((library_name, name, kinds)) = function else {
            return Err(End::Memory(self.at));
        };
        let mut arguments = Vec::new();
        for number in 0..kinds.len() as u32 {
            arguments.push(self.read(self.registers[ESP].wrapping_add(4 * number), 4)?);
        }
        let mut shown = Vec::new();
        for (kind, value) in kinds.bytes().zip(arguments.clone()) {
            shown.push(match kind {
                b's' | b'w' if value == 0 => "0".to_string(),
                b's' | b'w' => {
                    let text = self.text(value, kind == b'w');
                    if text.len() >= 3
                        && !self.texts.contains(&text)
                        && self.texts.len() < MOST_CALLS
                    {
                        self.texts.push(text.clone());
                    }
                    format!("\"{text}\"")
                }
                b'a' => {
                    let port = (self.read8(value.wrapping_add(2))? << 8)
                        | self.read8(value.wrapping_add(3))?;
                    let mut parts = Vec::new();
                    for byte in 4..8 {
                        parts.push(self.read8(value.wrapping_add(byte))?.to_string());
                    }
                    let address = format!("{}:{port}", parts.join("."));
                    if !self.texts.contains(&address) {
                        self.texts.push(address.clone());
                    }
                    address
                }
                b'i' if value < 10 => value.to_string(),
                _ => format!("0x{value:x}"),
            });
        }
        let argument = |number: usize| arguments.get(number).copied().unwrap_or(0);

        let mut ends = false;
        let answer: u32 = match *name {
            "ExitProcess" | "ExitThread" | "TerminateProcess" | "TerminateThread" | "exit"
            | "RtlExitUserThread" | "FatalAppExitA" => {
                ends = true;
                0
            }
            "LoadLibraryA" | "LoadLibraryExA" | "GetModuleHandleA" | "LoadLibraryW"
            | "LoadLibraryExW" | "GetModuleHandleW" => {
                let wide = name.ends_with('W');
                match argument(0) {
                    0 => 0x0040_0000,
                    address => {
                        let text = self.text(address, wide);
                        self.library_named(&text).map_or(0, |library| library.base)
                    }
                }
            }
            "GetProcAddress" => {
                let wanted = self.text(argument(1), false);
                // The name is what the call says, more than the address
                if let Some(last) = shown.last_mut() {
                    *last = format!("\"{wanted}\"");
                }
                self.function_named(&wanted)
            }
            "VirtualAlloc" => self.room(argument(1).min(4 << 20)),
            "VirtualAllocEx" => self.room(argument(2).min(4 << 20)),
            "GlobalAlloc" | "LocalAlloc" => self.room(argument(1).min(4 << 20)),
            "HeapAlloc" => self.room(argument(2).min(4 << 20)),
            "malloc" => self.room(argument(0).min(4 << 20)),
            "MapViewOfFile"
            | "gethostbyname"
            | "GetLastError"
            | "IsDebuggerPresent"
            | "WSAStartup"
            | "connect"
            | "bind"
            | "listen"
            | "closesocket"
            | "recv"
            | "WaitForSingleObject"
            | "Sleep"
            | "RegCloseKey"
            | "RegCreateKeyA"
            | "RegCreateKeyExA"
            | "RegOpenKeyExA"
            | "RegSetValueExA"
            | "URLDownloadToFileA"
            | "URLDownloadToFileW"
            | "URLDownloadToCacheFileA"
            | "SHGetFolderPathA"
            | "NtAllocateVirtualMemory"
            | "NtProtectVirtualMemory"
            | "NtWriteVirtualMemory"
            | "GetFileSize"
            | "SetFilePointer"
            | "_lread"
            | "system"
            | "fclose"
            | "free" => 0,
            "WinExec" | "ShellExecuteA" | "ShellExecuteW" => 33,
            "GetCurrentProcess" => 0xffff_ffff,
            "GetCurrentThread" => 0xffff_fffe,
            "GetCurrentProcessId" | "GetCurrentThreadId" => 0x1a4,
            "GetTickCount" => 0x0012_d687u32.wrapping_add(self.calls.len() as u32 * 0x400),
            "GetVersion" => 0x1db1_0106,
            "GetCommandLineA" | "GetCommandLineW" => TEXTS,
            "htons" => ((argument(0) & 0xff) << 8) | ((argument(0) >> 8) & 0xff),
            "inet_addr" => {
                let text = self.text(argument(0), false);
                let mut address = 0u32;
                for (place, part) in text.split('.').take(4).enumerate() {
                    address |= (part.parse::<u32>().unwrap_or(0) & 0xff) << (8 * place);
                }
                address
            }
            "send" | "_lwrite" => argument(2),
            "fwrite" => argument(2),
            "lstrlenA" | "strlen" => self.text(argument(0), false).len() as u32,
            "lstrcpyA" | "strcpy" | "lstrcatA" | "strcat" => {
                let source = self.text(argument(1), false);
                let mut to = argument(0);
                if name.contains("cat") {
                    to = to.wrapping_add(self.text(to, false).len() as u32);
                }
                self.put_text(to, &source, false);
                argument(0)
            }
            "RtlMoveMemory" | "memcpy" => {
                for number in 0..argument(2).min(4 << 20) {
                    let value = self.read8(argument(1).wrapping_add(number))?;
                    self.write8(argument(0).wrapping_add(number), value)?;
                }
                self.steps += argument(2).min(4 << 20) as u64;
                argument(0)
            }
            "RtlZeroMemory" | "memset" => {
                let (value, count) = match *name {
                    "memset" => (argument(1), argument(2)),
                    _ => (0, argument(1)),
                };
                for number in 0..count.min(4 << 20) {
                    self.write8(argument(0).wrapping_add(number), value)?;
                }
                self.steps += count.min(4 << 20) as u64;
                argument(0)
            }
            "GetTempPathA" | "GetTempPathW" => {
                self.put_text(argument(1), "C:\\Temp\\", name.ends_with('W'))
            }
            "GetSystemDirectoryA" | "GetSystemDirectoryW" => {
                self.put_text(argument(0), "C:\\Windows\\system32", name.ends_with('W'))
            }
            "GetWindowsDirectoryA" => self.put_text(argument(0), "C:\\Windows", false),
            "GetModuleFileNameA" | "GetModuleFileNameW" => {
                self.put_text(argument(1), "C:\\Office\\winword.exe", name.ends_with('W'))
            }
            "GetEnvironmentVariableA" | "GetEnvironmentVariableW" => {
                self.put_text(argument(1), "C:\\Temp", name.ends_with('W'))
            }
            "ExpandEnvironmentStringsA" | "ExpandEnvironmentStringsW" | "GetShortPathNameA" => {
                let wide = name.ends_with('W');
                let source = self.text(argument(0), wide);
                self.put_text(argument(1), &source, wide) + 1
            }
            "GetTempFileNameA" => {
                let folder = self.text(argument(0), false);
                self.put_text(argument(3), &format!("{folder}\\tmp1.tmp"), false);
                1
            }
            "SHGetSpecialFolderPathA" => {
                self.put_text(argument(1), "C:\\Users\\user\\AppData", false);
                1
            }
            "ReadFile" | "WriteFile" | "InternetReadFile" | "WinHttpReadData" => {
                // The count of bytes that were read or written
                let (count, place) = match *name {
                    "WriteFile" => (argument(2), argument(3)),
                    "ReadFile" => (0, argument(3)),
                    _ => (0, argument(3)),
                };
                if place != 0 {
                    self.write(place, count, 4)?;
                }
                1
            }
            "CreateFileA"
            | "CreateFileW"
            | "CreateFileMappingA"
            | "CreateThread"
            | "CreateRemoteThread"
            | "OpenProcess"
            | "socket"
            | "WSASocketA"
            | "accept"
            | "InternetOpenA"
            | "InternetOpenW"
            | "InternetConnectA"
            | "InternetOpenUrlA"
            | "HttpOpenRequestA"
            | "WinHttpOpen"
            | "WinHttpConnect"
            | "WinHttpOpenRequest"
            | "_lcreat"
            | "_lopen"
            | "fopen"
            | "GetProcessHeap"
            | "HeapCreate"
            | "CreateToolhelp32Snapshot"
            | "FindFirstFileA"
            | "GetDesktopWindow" => 0x100 + 4 * self.calls.len() as u32,
            _ => 1,
        };

        if self.calls.len() >= MOST_CALLS {
            return Err(End::Calls);
        }
        self.calls.push(format!("{name}({})", shown.join(", ")));
        self.registers[EAX] = answer;
        if *library_name != "msvcrt.dll" {
            self.registers[ESP] = self.registers[ESP].wrapping_add(4 * kinds.len() as u32);
        }
        self.at = back;
        if ends {
            return Err(End::Left);
        }
        Ok(())
    }

    fn run(mut self) -> Run {
        let end = loop {
            self.steps += 1;
            if self.steps > self.most_steps {
                break End::Steps;
            }
            if let Err(end) = self.step() {
                break end;
            }
        };
        let mut image = self.regions.swap_remove(0).bytes;
        image.truncate(image.len() - AFTER_IMAGE);
        Run {
            end,
            steps: self.steps,
            calls: self.calls,
            texts: self.texts,
            ran_written: self.ran_written,
            image_writes: self.image_writes,
            read_libraries: self.read_libraries,
            read_names: self.read_names,
            image,
        }
    }
}

/// Runs the bytes from `start` on, for at most `most_steps` steps.
pub fn run(image: &[u8], start: usize, most_steps: u64) -> Run {
    Machine::new(image, start, most_steps).run()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compares the machine with another one on programs from a file, if there is one.
    #[test]
    fn differential() {
        let Ok(path) = std::env::var("EMULATE_VECTORS") else {
            return;
        };
        let text = std::fs::read_to_string(path).unwrap();
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len() / 2)
                .map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
                .collect()
        };
        let (mut bad, mut all) = (0, 0);
        for line in text.lines() {
            let fields: Vec<&str> = line.split('|').collect();
            let code = hex(fields[0]);
            let wanted: Vec<u32> = fields[1].split(',').map(|n| n.parse().unwrap()).collect();
            let wanted_image = hex(fields[2]);
            let mut machine = Machine::new(&code, 0, 100_000);
            let end = IMAGE + code.len() as u32;
            let mut stopped = None;
            while machine.at != end {
                machine.steps += 1;
                if machine.steps > 20_000 {
                    stopped = Some(End::Steps);
                    break;
                }
                if let Err(why) = machine.step() {
                    stopped = Some(why);
                    break;
                }
            }
            let mut got: Vec<u32> = machine.registers.to_vec();
            got.push(machine.flags() & 0xcc5);
            let image = machine.regions[0].bytes[..code.len()].to_vec();
            all += 1;
            let checked = fields
                .get(3)
                .map_or(0xcc5, |mask| mask.parse::<u32>().unwrap());
            let mut wanted_masked = wanted.clone();
            wanted_masked[8] &= checked;
            got[8] &= checked;
            if stopped.is_some() || got != wanted_masked || image != wanted_image {
                bad += 1;
                if bad <= 12 {
                    println!("{}\n  stopped {stopped:?}\n  got    {got:x?}\n  wanted {wanted_masked:x?} image same {}", fields[0], image == wanted_image);
                }
            }
        }
        println!("{bad} of {all} differ");
        assert_eq!(bad, 0);
    }
}

#[cfg(test)]
mod fuzz {
    #[test]
    fn hostile_bytes_do_not_hang_or_panic() {
        // Random and structured bytes, run as shellcode, must always stop within the cap
        let mut state = 0x9e37_79b9u32;
        let mut rand = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let start = std::time::Instant::now();
        for round in 0..4000u32 {
            let len = (rand() % 4000 + 1) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| rand() as u8).collect();
            // Sprinkle instructions that tend to loop or touch memory
            for _ in 0..round % 40 {
                let at = (rand() as usize) % bytes.len();
                bytes[at] = *[0xe8u8, 0xe9, 0xeb, 0xe2, 0xff, 0x64, 0xf7, 0xa4, 0xc3, 0x60]
                    .get((rand() as usize) % 10)
                    .unwrap();
            }
            let start_at = (rand() as usize) % bytes.len();
            let run = super::run(&bytes, start_at, 200_000);
            assert!(run.steps <= 200_001, "steps {} round {round}", run.steps);
        }
        assert!(start.elapsed().as_secs() < 60, "took {:?}", start.elapsed());
    }
}
