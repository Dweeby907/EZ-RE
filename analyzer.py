"""
EZ-RE  -  Easy Reverse Engineering : analysis engine
-----------------------------------------------------
Pure-logic module (no GUI). Loads a binary, figures out what it is,
what it can do, what text is hidden inside it, and disassembles its
code into assembly + plain-English explanations.

Built on:
  * pefile   -> Windows PE (.exe / .dll) parsing
  * capstone -> the disassembly engine the pros use
"""

import os
import re
import struct
import datetime

import capstone

try:
    import pefile
    HAVE_PEFILE = True
except Exception:                      # pragma: no cover
    HAVE_PEFILE = False


# ---------------------------------------------------------------------------
#  Plain-English dictionary for assembly instructions
# ---------------------------------------------------------------------------
# Maps an instruction "mnemonic" (the first word of an asm line) to a short
# sentence a normal person can understand.
INSTRUCTION_HELP = {
    "mov":   "Copy a value from one place to another",
    "movzx": "Copy a small value into a bigger box, padding with zeros",
    "movsx": "Copy a small value into a bigger box, keeping its sign",
    "lea":   "Work out a memory address (without reading from it)",
    "push":  "Put a value onto the stack (temporary scratch storage)",
    "pop":   "Take the top value off the stack",
    "call":  "Run a function, then continue here when it returns",
    "ret":   "Return from this function back to whoever called it",
    "jmp":   "Jump to another part of the code (always)",
    "je":    "Jump only if the previous compare was EQUAL",
    "jz":    "Jump only if the previous result was ZERO",
    "jne":   "Jump only if the previous compare was NOT equal",
    "jnz":   "Jump only if the previous result was NOT zero",
    "jg":    "Jump if greater than",
    "jge":   "Jump if greater than or equal",
    "jl":    "Jump if less than",
    "jle":   "Jump if less than or equal",
    "ja":    "Jump if above (unsigned greater)",
    "jb":    "Jump if below (unsigned less)",
    "js":    "Jump if the result was negative",
    "jns":   "Jump if the result was not negative",
    "cmp":   "Compare two values (sets up the next jump)",
    "test":  "Check two values together, often 'is this zero?'",
    "add":   "Add two numbers",
    "sub":   "Subtract one number from another",
    "imul":  "Multiply (signed)",
    "mul":   "Multiply (unsigned)",
    "idiv":  "Divide (signed)",
    "div":   "Divide (unsigned)",
    "inc":   "Add 1",
    "dec":   "Subtract 1",
    "and":   "Bitwise AND (keep bits that are on in BOTH)",
    "or":    "Bitwise OR (turn on bits that are on in EITHER)",
    "xor":   "Bitwise XOR  (xor x,x is a fast way to make x = 0)",
    "not":   "Flip every bit",
    "neg":   "Make a number negative",
    "shl":   "Shift bits left (multiply by 2 each step)",
    "shr":   "Shift bits right (divide by 2 each step)",
    "sar":   "Shift bits right, keeping the sign",
    "nop":   "Do nothing (placeholder / padding)",
    "leave": "Clean up this function's stack frame",
    "enter": "Set up a new stack frame for a function",
    "int3":  "Breakpoint - traps a debugger",
    "int":   "Ask the operating system to do something (interrupt)",
    "syscall": "Ask the operating system kernel to do something",
    "cdq":   "Sign-extend a number before dividing",
    "cdqe":  "Grow a 32-bit value to 64-bit, keeping its sign",
    "endbr64": "Safety marker for where jumps are allowed to land",
    "endbr32": "Safety marker for where jumps are allowed to land",
    "hlt":   "Halt the processor",
}

# Groups so the GUI can colour-code lines.
JUMP_SET = {"jmp", "je", "jz", "jne", "jnz", "jg", "jge", "jl", "jle",
            "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp"}


def explain_instruction(mnemonic):
    """Return a friendly sentence for an instruction, or a sensible guess."""
    m = mnemonic.lower()
    if m in INSTRUCTION_HELP:
        return INSTRUCTION_HELP[m]
    if m.startswith("j"):
        return "Conditionally jump somewhere else in the code"
    if m.startswith("set"):
        return "Set a value to 1 or 0 based on the last compare"
    if m.startswith("cmov"):
        return "Conditionally copy a value"
    if m.startswith("f"):
        return "Floating-point (decimal number) math operation"
    if m.startswith(("movd", "movq", "movap", "movup", "pxor", "padd", "psub")):
        return "Move/calculate with multiple numbers at once (SIMD/vector)"
    return "Less-common CPU instruction"


# ---------------------------------------------------------------------------
#  Registers - the CPU's little built-in scratchpads
# ---------------------------------------------------------------------------
# Each entry: the plain-English job of that register. We list the 64-bit name;
# the 32/16/8-bit nicknames (eax/ax/al ...) are mapped to the same meaning.
REGISTER_HELP = {
    "rax": "Main scratch register; also where functions leave their answer",
    "rbx": "General-purpose storage (kept safe across function calls)",
    "rcx": "General scratch; often a counter or the 1st argument",
    "rdx": "General scratch; often the 2nd argument or extra math result",
    "rsi": "'Source' pointer - where data is copied FROM",
    "rdi": "'Destination' pointer - where data is copied TO",
    "rbp": "Base pointer - bookmarks the current function's stack area",
    "rsp": "Stack pointer - points at the top of the stack right now",
    "rip": "Instruction pointer - the address of the line running now",
    "r8":  "General-purpose scratch register",
    "r9":  "General-purpose scratch register",
    "r10": "General-purpose scratch register",
    "r11": "General-purpose scratch register",
    "r12": "General-purpose scratch register",
    "r13": "General-purpose scratch register",
    "r14": "General-purpose scratch register",
    "r15": "General-purpose scratch register",
}
# nickname -> canonical 64-bit name (so eax/ax/al all explain as rax, etc.)
_REG_ALIASES = {
    "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "eip": "rip", "ip": "rip",
}
for _i in range(8, 16):
    for _suf in ("d", "w", "b"):
        _REG_ALIASES[f"r{_i}{_suf}"] = f"r{_i}"

_REG_TOKEN = re.compile(r"\b([a-z][a-z0-9]{1,3})\b")

_RIP_REL = re.compile(r"\[rip ([+\-]) (0x[0-9a-fA-F]+)\]")
_ABS_MEM = re.compile(r"\[(0x[0-9a-fA-F]+)\]")
_IMM_HEX = re.compile(r"^0x[0-9a-fA-F]+$")     # a bare immediate like "0x401000"


def _mem_target(addr, size, op_str):
    """
    Work out the absolute memory address an instruction points at, if any.
    Handles RIP-relative ([rip + 0x..]) and absolute ([0x..]) operands -
    exactly the shapes used to call imported functions through the IAT.
    Returns an int address or None.
    """
    m = _RIP_REL.search(op_str)
    if m:
        disp = int(m.group(2), 16)
        if m.group(1) == "-":
            disp = -disp
        return addr + size + disp          # rip points at the NEXT instruction
    m = _ABS_MEM.search(op_str)
    if m:
        return int(m.group(1), 16)
    return None


def explain_operands(op_str):
    """
    Look at an instruction's operands and explain any CPU registers found.
    Returns a list of (register_text, meaning). Also notes memory access.
    """
    out = []
    seen = set()
    for tok in _REG_TOKEN.findall(op_str.lower()):
        canon = tok if tok in REGISTER_HELP else _REG_ALIASES.get(tok)
        if canon and canon not in seen:
            seen.add(canon)
            label = tok if tok == canon else f"{tok} (part of {canon})"
            out.append((label, REGISTER_HELP[canon]))
    if "[" in op_str:
        out.append(("[ ... ]",
                    "Square brackets mean 'the value stored in memory AT this "
                    "address', not the address itself"))
    if "ptr" in op_str.lower():
        out.append(("ptr",
                    "'ptr' just labels how many bytes are being read/written "
                    "(byte/word/dword/qword = 1/2/4/8 bytes)"))
    return out


# ---------------------------------------------------------------------------
#  What do the common Windows/OS functions actually DO?
# ---------------------------------------------------------------------------
# Keyed by lower-case function name (without the A/W/Ex suffix where helpful).
# Used to annotate the Imports tab in plain English.
API_HELP = {
    # --- files ---
    "createfile": "Open or create a file (or device/pipe)",
    "readfile": "Read bytes out of a file",
    "writefile": "Write bytes into a file",
    "deletefile": "Delete a file",
    "copyfile": "Copy a file",
    "movefile": "Move or rename a file",
    "findfirstfile": "Start listing files in a folder",
    "findnextfile": "Continue listing files in a folder",
    "getfilesize": "Ask how big a file is",
    "setfilepointer": "Jump to a position inside a file",
    "createdirectory": "Make a new folder",
    "gettemppath": "Find the system's temp folder",
    "getmodulefilename": "Get the path of the running program itself",
    # --- memory / process ---
    "virtualalloc": "Reserve a chunk of memory",
    "virtualallocex": "Reserve memory inside ANOTHER process (injection)",
    "virtualprotect": "Change memory permissions (e.g. make data runnable)",
    "writeprocessmemory": "Write into ANOTHER program's memory (injection)",
    "readprocessmemory": "Read ANOTHER program's memory",
    "createremotethread": "Start code running inside another process (injection)",
    "createprocess": "Launch another program",
    "openprocess": "Get a handle to another running program",
    "terminateprocess": "Kill a running program",
    "shellexecute": "Open a file/URL/program the way double-clicking would",
    "winexec": "Run a program (old-style)",
    "exitprocess": "Quit this program",
    "getcurrentprocess": "Get a handle to itself",
    "sleep": "Pause for a while (often used to dodge sandboxes)",
    "createthread": "Start a new thread (do two things at once)",
    # --- dynamic loading ---
    "loadlibrary": "Load an extra DLL of code at runtime",
    "getprocaddress": "Find a function inside a loaded DLL by name",
    "getmodulehandle": "Get a handle to an already-loaded DLL",
    # --- registry ---
    "regopenkey": "Open a Windows registry key (a settings entry)",
    "regopenkeyex": "Open a Windows registry key (a settings entry)",
    "regsetvalue": "Change a registry setting",
    "regsetvalueex": "Change a registry setting",
    "regqueryvalue": "Read a registry setting",
    "regqueryvalueex": "Read a registry setting",
    "regcreatekey": "Create a new registry key",
    "regdeletekey": "Delete a registry key",
    "regclosekey": "Close a registry key when done",
    # --- networking ---
    "socket": "Create a network connection endpoint",
    "connect": "Connect out to a server",
    "bind": "Reserve a local port to listen on",
    "listen": "Wait for incoming connections (server)",
    "accept": "Accept an incoming connection",
    "send": "Send data over the network",
    "recv": "Receive data from the network",
    "wsastartup": "Start up Windows networking",
    "gethostbyname": "Look up a server's IP from its name (DNS)",
    "getaddrinfo": "Look up a server's address (DNS)",
    "internetopen": "Begin using the internet (WinINet)",
    "internetconnect": "Connect to an internet server",
    "httpopenrequest": "Prepare a web (HTTP) request",
    "httpsendrequest": "Send a web (HTTP) request",
    "internetreadfile": "Download data from the web",
    "urldownloadtofile": "Download a file from a URL straight to disk",
    "winhttpopen": "Begin using the internet (WinHTTP)",
    # --- input / spying ---
    "getasynckeystate": "Check if a key is being pressed (keylogger building block)",
    "getkeystate": "Check the state of a key",
    "setwindowshookex": "Install a hook to watch keystrokes/mouse system-wide",
    "getforegroundwindow": "Find which window the user is using",
    "getwindowtext": "Read the title of a window",
    "keybd_event": "Fake a keypress",
    # --- screen / clipboard ---
    "getdc": "Get a handle to draw on / read the screen",
    "bitblt": "Copy pixels (used for screenshots)",
    "getclipboarddata": "Read what the user copied",
    "setclipboarddata": "Change the clipboard contents",
    "openclipboard": "Open the clipboard for reading/writing",
    # --- crypto ---
    "cryptacquirecontext": "Start using Windows encryption",
    "cryptencrypt": "Encrypt data (legit security OR ransomware)",
    "cryptdecrypt": "Decrypt data",
    "cryptgenkey": "Generate an encryption key",
    "cryptgenrandom": "Generate secure random numbers",
    # --- anti-analysis ---
    "isdebuggerpresent": "Check if a debugger is watching (anti-analysis)",
    "checkremotedebuggerpresent": "Check if a debugger is attached (anti-analysis)",
    "outputdebugstring": "Print a debug message (sometimes anti-analysis)",
    "gettickcount": "Read the system timer (sometimes used to detect sandboxes)",
    # --- info gathering ---
    "getcomputername": "Get the PC's name",
    "getusername": "Get the logged-in user's name",
    "getsysteminfo": "Get hardware/CPU details",
    "getversion": "Get the Windows version",
    "getvolumeinformation": "Get drive details (sometimes a serial fingerprint)",
    # --- ui ---
    "messagebox": "Pop up a message box",
    "createwindowex": "Create a window",
    "showwindow": "Show or hide a window",
    "getmodulehandlea": "Get a handle to an already-loaded DLL",
    # --- C runtime ---
    "malloc": "Reserve memory",
    "free": "Give memory back",
    "memcpy": "Copy a block of memory",
    "memset": "Fill a block of memory with one value",
    "strcpy": "Copy text",
    "strlen": "Measure the length of text",
    "printf": "Print formatted text",
    "fopen": "Open a file",
    "system": "Run a shell command",
    "exit": "Quit the program",
}


def explain_api(func_name):
    """Plain-English description of an imported function, or '' if unknown."""
    n = func_name.lower().lstrip("_")
    # try exact, then strip common A/W/Ex suffixes and retry
    candidates = [n]
    if n.endswith(("a", "w")) and len(n) > 2:
        candidates.append(n[:-1])
    if n.endswith("ex"):
        candidates.append(n[:-2])
    if n.endswith(("exa", "exw")):
        candidates.append(n[:-3])
    for c in candidates:
        if c in API_HELP:
            return API_HELP[c]
    # prefix match as a last resort (handles RegOpenKeyExA -> regopenkey)
    for key, desc in API_HELP.items():
        if n.startswith(key):
            return desc
    return ""


# ---------------------------------------------------------------------------
#  Glossary - short definitions the GUI shows as hover help
# ---------------------------------------------------------------------------
GLOSSARY = {
    "entry point": "The very first instruction that runs when the program starts.",
    "section": "A labelled region of the file. Code, text, and data each live "
               "in their own section.",
    "import": "A function the program borrows from Windows or another library "
              "instead of writing itself.",
    "export": "A function this file offers OUT for other programs to use "
              "(common in DLLs).",
    "string": "A run of readable text found inside the file.",
    "hex": "The raw bytes of the file shown as hexadecimal numbers.",
    "architecture": "Which kind of CPU the program is built for (e.g. 64-bit "
                    "Intel).",
    "disassembly": "Turning the raw bytes back into human-readable CPU "
                   "instructions.",
    "stack": "A scratch area of memory the program uses for temporary values "
             "and to remember where to return after a function.",
    "register": "A tiny, super-fast storage slot built into the CPU itself.",
}


# ---------------------------------------------------------------------------
#  Capability detection - the "what can this thing DO?" feature
# ---------------------------------------------------------------------------
# Each capability maps to a list of substrings. If any imported function or
# string contains the substring, we flag the capability. Matching is
# case-insensitive.
CAPABILITY_RULES = [
    ("Networking / Internet",
     "Can talk over the network or the internet (download, upload, connect to servers).",
     ["socket", "connect", "wsastartup", "recv", "send", "inet_",
      "internetopen", "httpsendrequest", "httpopenrequest", "urldownload",
      "winhttp", "getaddrinfo", "gethostby", "bind", "listen", "accept"]),

    ("Reads / Writes Files",
     "Can open, read, create, or delete files on the disk.",
     ["createfile", "readfile", "writefile", "deletefile", "copyfile",
      "movefile", "findfirstfile", "fopen", "fwrite", "fread", "_open"]),

    ("Windows Registry",
     "Can read or change Windows settings stored in the registry.",
     ["regopenkey", "regsetvalue", "regqueryvalue", "regcreatekey",
      "regdeletekey", "regclosekey", "reggetvalue"]),

    ("Runs Other Programs",
     "Can launch other programs or shell commands.",
     ["createprocess", "shellexecute", "winexec", "system(", "_wsystem",
      "cmd.exe", "powershell", "/bin/sh", "execve"]),

    ("Keyboard / Mouse Watching",
     "Can watch what keys you press or hook your input (possible keylogger).",
     ["getasynckeystate", "getkeystate", "setwindowshookex", "getkeyboardstate",
      "keybd_event", "getrawinputdata"]),

    ("Screen / Screenshots",
     "Can capture what's on the screen.",
     ["bitblt", "getdc", "createcompatibledc", "createcompatiblebitmap",
      "getwindowdc", "printwindow"]),

    ("Webcam / Audio Capture",
     "Can record from the camera or microphone.",
     ["capcreatecapturewindow", "waveinopen", "directsound", "mciSendString",
      "avicap"]),

    ("Encryption / Crypto",
     "Uses encryption - could be legit security OR could be ransomware.",
     ["cryptencrypt", "cryptdecrypt", "cryptacquirecontext", "bcryptencrypt",
      "cryptgenkey", "aes", "rc4", "advapi"]),

    ("Anti-Debugging / Evasion",
     "Tries to detect if it's being analysed or debugged (often shady).",
     ["isdebuggerpresent", "checkremotedebugger", "ntqueryinformationprocess",
      "outputdebugstring", "getticksount", "rdtsc"]),

    ("Memory Injection",
     "Can write code into other programs' memory (classic malware technique).",
     ["virtualalloc", "virtualprotect", "writeprocessmemory",
      "createremotethread", "readprocessmemory", "ntmapviewofsection",
      "setthreadcontext", "queueuserapc"]),

    ("Loads Code at Runtime",
     "Pulls in extra code while running, which can hide its true behaviour.",
     ["loadlibrary", "getprocaddress", "ldrloaddll"]),

    ("Clipboard Access",
     "Can read or change what you've copied.",
     ["getclipboarddata", "setclipboarddata", "openclipboard"]),

    ("Persistence / Startup",
     "May try to survive reboots and start automatically.",
     ["currentversion\\run", "schtasks", "startup", "createservice",
      "winlogon", "userinit"]),

    ("Collects Device Info",
     "Gathers details about your computer (name, user, hardware).",
     ["getcomputername", "getusername", "getsysteminfo", "gethostname",
      "getadaptersinfo", "getvolumeinformation"]),
]


def detect_capabilities(haystacks):
    """
    haystacks: iterable of strings (imported function names + extracted strings)
    Returns a list of (title, description, matched_terms) for each capability hit.
    """
    lowered = [h.lower() for h in haystacks]
    blob = "\n".join(lowered)
    results = []
    for title, desc, needles in CAPABILITY_RULES:
        hits = sorted({n for n in needles if n in blob})
        if hits:
            results.append((title, desc, hits))
    return results


# ---------------------------------------------------------------------------
#  String extraction
# ---------------------------------------------------------------------------
def extract_strings(data, min_len=4, limit=5000):
    """Pull readable ASCII and UTF-16 strings out of raw bytes."""
    found = []

    # ASCII / latin runs of printable characters
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for m in ascii_re.finditer(data):
        found.append((m.start(), m.group().decode("latin-1")))
        if len(found) >= limit:
            break

    # UTF-16LE (very common in Windows binaries)
    utf16_re = re.compile((rb"(?:[\x20-\x7e]\x00){%d,}" % min_len))
    for m in utf16_re.finditer(data):
        try:
            text = m.group().decode("utf-16le")
        except Exception:
            continue
        found.append((m.start(), text))
        if len(found) >= limit * 2:
            break

    found.sort(key=lambda t: t[0])
    return found


# ---------------------------------------------------------------------------
#  The main analysis object
# ---------------------------------------------------------------------------
class BinaryAnalysis:
    """Loads a file and exposes everything the GUI needs."""

    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        with open(path, "rb") as f:
            self.data = f.read()

        self.size = len(self.data)
        self.fmt = "Unknown"
        self.arch = "Unknown"
        self.bits = 0
        self.entry_point = None
        self.image_base = 0
        self.compile_time = None
        self.sections = []          # list of dicts
        self.imports = []           # list of "dll!func" strings
        self.exports = []
        self.warnings = []
        self.iat_map = {}           # IAT slot address -> "dll!func"
        self.export_map = {}        # function address -> export name
        self.xrefs = {}             # "dll!func" -> [call-site addresses]
        self.functions = []         # [{start, name, count}] after analyze_code

        self._code_section = None   # (data_bytes, virtual_addr) for disasm

        self._identify()

    # -- format detection ---------------------------------------------------
    def _identify(self):
        if self.data[:2] == b"MZ":
            self._parse_pe()
        elif self.data[:4] == b"\x7fELF":
            self._parse_elf()
        else:
            self.fmt = "Raw / Unknown binary"
            self.warnings.append(
                "This isn't a Windows .exe or a Linux program I recognise. "
                "I'll still show you the text inside and try to disassemble it."
            )
            # assume 64-bit x86 for a best-effort disassembly
            self.arch, self.bits = "x86-64 (guessed)", 64
            self._code_section = (self.data, 0)

    # -- PE (Windows) -------------------------------------------------------
    def _parse_pe(self):
        if not HAVE_PEFILE:
            self.fmt = "Windows PE (pefile missing)"
            self._code_section = (self.data, 0)
            return
        try:
            pe = pefile.PE(data=self.data, fast_load=False)
        except Exception as e:
            self.fmt = "Windows PE (corrupt?)"
            self.warnings.append(f"Couldn't fully parse the PE header: {e}")
            self._code_section = (self.data, 0)
            return

        self.fmt = "Windows program (PE)"
        machine = pe.FILE_HEADER.Machine
        if machine == 0x8664:
            self.arch, self.bits = "x86-64 (64-bit Intel/AMD)", 64
        elif machine == 0x14c:
            self.arch, self.bits = "x86 (32-bit Intel)", 32
        elif machine in (0xAA64,):
            self.arch, self.bits = "ARM64", 64
        elif machine in (0x1c0, 0x1c4):
            self.arch, self.bits = "ARM (32-bit)", 32
        else:
            self.arch, self.bits = f"machine 0x{machine:x}", 64

        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.entry_point = (self.image_base +
                            pe.OPTIONAL_HEADER.AddressOfEntryPoint)

        try:
            ts = pe.FILE_HEADER.TimeDateStamp
            if ts:
                self.compile_time = datetime.datetime.utcfromtimestamp(ts)
        except Exception:
            pass

        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        if is_dll:
            self.fmt = "Windows library (DLL)"

        # sections
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            self.sections.append({
                "name": name,
                "vaddr": self.image_base + s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "rawsize": s.SizeOfRawData,
                "exec": bool(s.Characteristics & 0x20000000),
                "write": bool(s.Characteristics & 0x80000000),
                "read": bool(s.Characteristics & 0x40000000),
            })

        # pick the code section for disassembly (prefer .text / executable)
        code = None
        for s in pe.sections:
            if s.Characteristics & 0x20000000:        # executable
                code = (s.get_data(), self.image_base + s.VirtualAddress)
                if s.Name.rstrip(b"\x00") == b".text":
                    break
        self._code_section = code or (self.data, self.image_base)

        # imports (and remember each function's IAT slot address for xrefs)
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin-1", "replace")
                for imp in entry.imports:
                    fn = (imp.name.decode("latin-1", "replace")
                          if imp.name else f"ordinal_{imp.ordinal}")
                    full = f"{dll}!{fn}"
                    self.imports.append(full)
                    if imp.address:
                        self.iat_map[imp.address] = full

        # exports (remember their addresses so we can name functions)
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    name = exp.name.decode("latin-1", "replace")
                    self.exports.append(name)
                    self.export_map[self.image_base + exp.address] = name

    # -- ELF (Linux) - header, sections and dynamic-symbol imports ----------
    def _parse_elf(self):
        self.fmt = "Linux program (ELF)"
        d = self.data
        ei_class = d[4]
        self.bits = 64 if ei_class == 2 else 32
        en = "<" if d[5] == 1 else ">"
        is64 = self.bits == 64
        try:
            e_type = struct.unpack_from(en + "H", d, 16)[0]
            e_machine = struct.unpack_from(en + "H", d, 18)[0]
            machines = {0x3e: "x86-64", 0x03: "x86 (32-bit)",
                        0xb7: "ARM64", 0x28: "ARM"}
            self.arch = machines.get(e_machine, f"machine 0x{e_machine:x}")
            if e_type == 3:
                self.fmt = "Linux shared library (.so)"
            if is64:
                self.entry_point = struct.unpack_from(en + "Q", d, 24)[0]
                e_shoff = struct.unpack_from(en + "Q", d, 40)[0]
                e_shentsize = struct.unpack_from(en + "H", d, 58)[0]
                e_shnum = struct.unpack_from(en + "H", d, 60)[0]
                e_shstrndx = struct.unpack_from(en + "H", d, 62)[0]
            else:
                self.entry_point = struct.unpack_from(en + "I", d, 24)[0]
                e_shoff = struct.unpack_from(en + "I", d, 32)[0]
                e_shentsize = struct.unpack_from(en + "H", d, 46)[0]
                e_shnum = struct.unpack_from(en + "H", d, 48)[0]
                e_shstrndx = struct.unpack_from(en + "H", d, 50)[0]
        except Exception as e:
            self.warnings.append(f"Couldn't fully read ELF header: {e}")
            self._code_section = (d, self.entry_point or 0)
            return

        # --- parse the section header table ---
        secs = []                       # (name, type, flags, addr, offset, size, entsize, link)
        try:
            for k in range(e_shnum):
                off = e_shoff + k * e_shentsize
                if is64:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
                        struct.unpack_from(en + "IIQQQQ", d, off)
                    sh_link = struct.unpack_from(en + "I", d, off + 40)[0]
                    sh_entsize = struct.unpack_from(en + "Q", d, off + 56)[0]
                else:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
                        struct.unpack_from(en + "IIIIII", d, off)
                    sh_link = struct.unpack_from(en + "I", d, off + 24)[0]
                    sh_entsize = struct.unpack_from(en + "I", d, off + 36)[0]
                secs.append([sh_name, sh_type, sh_flags, sh_addr, sh_offset,
                             sh_size, sh_entsize, sh_link])
            # section-name string table
            strtab_off = secs[e_shstrndx][4]

            def sname(n):
                end = d.index(b"\x00", strtab_off + n)
                return d[strtab_off + n:end].decode("latin-1", "replace")

            for s in secs:
                name = sname(s[0])
                s.append(name)
                if s[1] == 0:           # SHT_NULL
                    continue
                self.sections.append({
                    "name": name,
                    "vaddr": s[3],
                    "vsize": s[5],
                    "rawsize": s[5],
                    "exec": bool(s[2] & 0x4),     # SHF_EXECINSTR
                    "write": bool(s[2] & 0x1),    # SHF_WRITE
                    "read": bool(s[2] & 0x2),     # SHF_ALLOC
                })
                if name == ".text":
                    self._code_section = (d[s[4]:s[4] + s[5]], s[3])

            # --- imports from the dynamic symbol table (.dynsym / .dynstr) ---
            dynsym = next((s for s in secs if s[-1] == ".dynsym"), None)
            if dynsym:
                dynstr_off = secs[dynsym[7]][4]
                sym_off, sym_size, sym_ent = dynsym[4], dynsym[5], dynsym[6] or (
                    24 if is64 else 16)
                for o in range(sym_off, sym_off + sym_size, sym_ent):
                    st_name = struct.unpack_from(en + "I", d, o)[0]
                    if is64:
                        st_shndx = struct.unpack_from(en + "H", d, o + 6)[0]
                    else:
                        st_shndx = struct.unpack_from(en + "H", d, o + 14)[0]
                    if st_name == 0 or st_shndx != 0:   # only undefined = imported
                        continue
                    end = d.index(b"\x00", dynstr_off + st_name)
                    nm = d[dynstr_off + st_name:end].decode("latin-1", "replace")
                    if nm:
                        self.imports.append(f"libc/so!{nm}")
        except Exception as e:
            self.warnings.append(f"Couldn't fully read ELF sections: {e}")

        if not self._code_section:
            self._code_section = (d, self.entry_point or 0)

    # -- capstone setup -----------------------------------------------------
    def _capstone(self):
        if self.bits == 64 and "arm" in self.arch.lower():
            return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        if "arm" in self.arch.lower():
            return capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        mode = capstone.CS_MODE_64 if self.bits == 64 else capstone.CS_MODE_32
        return capstone.Cs(capstone.CS_ARCH_X86, mode)

    # -- public: disassembly ------------------------------------------------
    def disassemble(self, max_instructions=4000):
        """
        Yields dicts: {addr, bytes, mnemonic, op_str, text, explain, is_jump,
                       is_call, is_ret}
        """
        if not self._code_section:
            return
        data, base = self._code_section
        try:
            md = self._capstone()
        except Exception as e:
            self.warnings.append(f"Disassembler couldn't start: {e}")
            return
        md.detail = False
        count = 0
        for insn in md.disasm(data, base):
            mn = insn.mnemonic
            yield {
                "addr": insn.address,
                "size": insn.size,
                "bytes": insn.bytes.hex(" "),
                "mnemonic": mn,
                "op_str": insn.op_str,
                "text": f"{mn} {insn.op_str}".strip(),
                "explain": explain_instruction(mn),
                "is_jump": mn.lower() in JUMP_SET,
                "is_call": mn.lower() == "call",
                "is_ret": mn.lower().startswith("ret"),
                "mem_target": _mem_target(insn.address, insn.size, insn.op_str),
                # a jump/call to a fixed address INSIDE this program's code
                "code_target": (int(insn.op_str, 16)
                                if (mn.lower() in JUMP_SET
                                    or mn.lower() == "call")
                                and _IMM_HEX.match(insn.op_str)
                                else None),
            }
            count += 1
            if count >= max_instructions:
                break

    # -- public: disassemble once, find call-sites AND functions ------------
    def analyze_code(self, max_instructions=4000):
        """
        Disassemble the code section once, returning the full list of
        instruction dicts. Side effects:
          * fills self.xrefs:  "dll!func" -> [addresses that call it]
          * tags each calling instruction with insn["calls_import"]
          * detects function boundaries -> self.functions, and tags each
            instruction with insn["func_start"]
        """
        insns = list(self.disassemble(max_instructions))
        if not insns:
            self.functions = []
            return insns

        # --- import call-sites (cross references) ---
        self.xrefs = {}
        for insn in insns:
            tgt = insn.get("mem_target")
            if tgt is not None and tgt in self.iat_map:
                name = self.iat_map[tgt]
                insn["calls_import"] = name
                self.xrefs.setdefault(name, []).append(insn["addr"])

        # --- where do functions start? ---
        addr_set = {insn["addr"] for insn in insns}
        lo, hi = insns[0]["addr"], insns[-1]["addr"]
        starts = {insns[0]["addr"]}                      # code always starts one
        if self.entry_point is not None and lo <= self.entry_point <= hi:
            starts.add(self.entry_point)
        for a in self.export_map:                        # exported functions
            if lo <= a <= hi:
                starts.add(a)

        prev_terminator = True   # treat very first instruction as after a break
        for insn in insns:
            op = insn["op_str"]
            mn = insn["mnemonic"].lower()
            # 1) a direct CALL to a fixed address => that address is a function
            if insn["is_call"] and _IMM_HEX.match(op):
                tgt = int(op, 16)
                if tgt in addr_set:
                    starts.add(tgt)
            # 2) a classic prologue right after a break => function start
            if prev_terminator and (mn == "endbr64" or mn == "endbr32"
                                    or (mn == "push" and op in (
                                        "rbp", "ebp"))):
                starts.add(insn["addr"])
            # a ret / unconditional jmp ends a block; padding does too
            prev_terminator = insn["is_ret"] or mn == "jmp" or mn == "int3"

        # --- assign every instruction to its function ---
        sorted_starts = sorted(starts)
        counts = {s: 0 for s in sorted_starts}
        cur = sorted_starts[0]
        si = 0
        nstarts = len(sorted_starts)
        for insn in insns:
            # advance current-function pointer as we cross start addresses
            while si + 1 < nstarts and insn["addr"] >= sorted_starts[si + 1]:
                si += 1
                cur = sorted_starts[si]
            insn["func_start"] = cur
            counts[cur] += 1

        self.functions = [
            {"start": s, "name": self.function_name(s), "count": counts[s]}
            for s in sorted_starts if counts[s] > 0
        ]
        self._last_insns = insns       # kept so pseudocode() can reuse them
        return insns

    def function_name(self, start):
        """Best-effort human name for a function at address `start`."""
        if start in self.export_map:
            return self.export_map[start]
        if self.entry_point is not None and start == self.entry_point:
            return "start  (program entry point)"
        return f"sub_{start:x}"

    # -- public: approximate pseudo-code for one function -------------------
    def pseudocode(self, func_start):
        """
        Turn a function's assembly into readable, C-like pseudo-code.

        This is a PATTERN-BASED approximation, not a true decompiler: it has
        no data-flow or type analysis. It's meant to make the shape of a
        function (its calls, branches, loops and returns) understandable to
        someone who can't read assembly.
        """
        insns = [i for i in getattr(self, "_last_insns", [])
                 if i.get("func_start") == func_start]
        if not insns:
            return "// (no code for this function in the analysed range)"

        own = {i["addr"] for i in insns}
        # label every in-function jump target
        labels = {}
        for i in insns:
            t = i.get("code_target")
            if t in own:
                labels.setdefault(t, f"loc_{t & 0xffff:04x}")

        out = [f"void {self.function_name(func_start)}()", "{"]
        pending = None     # remembers the last cmp/test for the next branch
        for i in insns:
            if i["addr"] in labels:
                out.append(f"{labels[i['addr']]}:")
            line, pending = self._lift_one(i, labels, pending)
            if line is not None:
                out.append("    " + line)
        out.append("}")
        return "\n".join(out)

    def _lift_one(self, insn, labels, pending):
        """Translate one instruction to a pseudo-code line. Returns (line, pending)."""
        mn = insn["mnemonic"].lower()
        ops = [o.strip() for o in insn["op_str"].split(",")] if insn["op_str"] else []

        def v(operand):                 # operand -> friendlier expression
            s = operand
            for sz in ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr ",
                       "xmmword ptr ", "ptr "):
                s = s.replace(sz, "")
            if "[" in s and "]" in s:
                s = "*(" + s.replace("[", "").replace("]", "") + ")"
            return s.strip()

        # things not worth showing as code
        if mn in ("nop", "int3", "endbr64", "endbr32", "hlt", "leave"):
            return None, pending
        if mn == "push":
            return (f"// save {v(ops[0])}" if ops else None), pending
        if mn == "pop":
            return (f"// restore {v(ops[0])}" if ops else None), pending

        if mn == "mov" or mn == "movzx" or mn == "movsx" or mn.startswith("movs"):
            if len(ops) == 2:
                return f"{v(ops[0])} = {v(ops[1])};", pending
        if mn == "lea" and len(ops) == 2:
            inner = ops[1].replace("[", "").replace("]", "")
            return f"{v(ops[0])} = &({inner});", pending
        if mn in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar",
                  "imul", "mul") and len(ops) == 2:
            if mn == "xor" and ops[0] == ops[1]:
                return f"{v(ops[0])} = 0;", pending
            sym = {"add": "+=", "sub": "-=", "and": "&=", "or": "|=",
                   "xor": "^=", "shl": "<<=", "shr": ">>=", "sar": ">>=",
                   "imul": "*=", "mul": "*="}[mn]
            return f"{v(ops[0])} {sym} {v(ops[1])};", pending
        if mn == "inc" and ops:
            return f"{v(ops[0])}++;", pending
        if mn == "dec" and ops:
            return f"{v(ops[0])}--;", pending
        if mn in ("cmp", "test") and len(ops) == 2:
            return None, (mn, v(ops[0]), v(ops[1]))     # remember, emit nothing

        if mn == "call":
            target = None
            if insn.get("calls_import"):
                target = insn["calls_import"].split("!", 1)[-1] + "(...)"
            elif insn.get("code_target") is not None:
                target = self.function_name(insn["code_target"]) + "()"
            else:
                target = v(insn["op_str"]) + "()"
            return f"eax = {target};", pending

        if insn["is_ret"]:
            return "return eax;", pending

        if mn == "jmp":
            tgt = insn.get("code_target")
            dest = labels.get(tgt, f"0x{tgt:x}" if tgt else v(insn["op_str"]))
            return f"goto {dest};", pending

        if mn in JUMP_SET:              # conditional jump
            tgt = insn.get("code_target")
            dest = labels.get(tgt, f"0x{tgt:x}" if tgt else v(insn["op_str"]))
            cond = self._jcc_condition(mn, pending)
            return f"if ({cond}) goto {dest};", None

        # fall-back: leave the raw instruction as a comment
        return f"// {insn['text']}", pending

    @staticmethod
    def _jcc_condition(mn, pending):
        """Build a human-readable condition for a conditional jump."""
        ops = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
               "jg": ">", "jge": ">=", "jl": "<", "jle": "<=",
               "ja": ">", "jae": ">=", "jb": "<", "jbe": "<="}
        if pending:
            kind, a, b = pending
            if kind == "test":
                if a == b:
                    return f"{a} == 0" if mn in ("je", "jz") else f"{a} != 0"
                return f"({a} & {b}) == 0" if mn in ("je", "jz") \
                    else f"({a} & {b}) != 0"
            if mn in ops:
                return f"{a} {ops[mn]} {b}"
            if mn in ("js",):
                return f"{a} < 0"
            if mn in ("jns",):
                return f"{a} >= 0"
        # no remembered compare
        plain = {"je": "equal", "jz": "zero", "jne": "not equal",
                 "jnz": "not zero", "js": "negative", "jns": "not negative"}
        return plain.get(mn, "condition")

    # -- public: deep explanation of one instruction -----------------------
    @staticmethod
    def explain_in_detail(insn):
        """
        Build a full plain-English breakdown of one disassembled instruction
        (the dict produced by disassemble()). Returns a list of
        (heading, body) pairs for the GUI's detail panel.
        """
        parts = []
        parts.append(("Instruction", insn["text"]))
        parts.append(("In plain English", insn["explain"]))
        if insn["is_call"]:
            parts.append(("Flow", "This RUNS a function and comes back here "
                                  "afterwards."))
        elif insn["is_ret"]:
            parts.append(("Flow", "This ENDS the current function and goes "
                                  "back to whoever called it."))
        elif insn["is_jump"]:
            parts.append(("Flow", "This JUMPS to a different spot in the code "
                                  "instead of continuing in order."))
        regs = explain_operands(insn["op_str"])
        if regs:
            body = "\n".join(f"  • {name} — {meaning}" for name, meaning in regs)
            parts.append(("The pieces it uses", body))
        parts.append(("Raw bytes", insn["bytes"] +
                      "  (this is what the instruction looks like as numbers "
                      "in the file)"))
        return parts

    # -- public: convenience summaries -------------------------------------
    def capabilities(self):
        names = self.imports + [s for _, s in self.strings()]
        return detect_capabilities(names)

    _string_cache = None

    def strings(self, min_len=4):
        if self._string_cache is None:
            self._string_cache = extract_strings(self.data, min_len=min_len)
        return self._string_cache

    def summary_lines(self):
        """Human friendly bullet points for the Overview tab."""
        lines = []
        lines.append(("File", self.name))
        lines.append(("Size", f"{self.size:,} bytes ({self.size/1024:.1f} KB)"))
        lines.append(("Type", self.fmt))
        lines.append(("CPU / Architecture", self.arch))
        lines.append(("Bitness", f"{self.bits}-bit" if self.bits else "unknown"))
        if self.entry_point is not None:
            lines.append(("Entry point (where it starts running)",
                          f"0x{self.entry_point:x}"))
        if self.compile_time:
            lines.append(("Build time stamp",
                          self.compile_time.strftime("%Y-%m-%d %H:%M:%S UTC")))
        lines.append(("Sections", str(len(self.sections))))
        lines.append(("Imported functions", str(len(self.imports))))
        if self.exports:
            lines.append(("Exported functions", str(len(self.exports))))
        return lines

    # -- public: a written paragraph describing the whole program -----------
    def plain_summary(self):
        """
        Generate a few sentences, in plain English, describing what this
        program is and what it can probably do. Honest and hedged - these
        are educated guesses from static clues, not certainties.
        """
        s = []

        # 1) what kind of file
        kind = {
            "Windows program (PE)": "a Windows program (.exe)",
            "Windows library (DLL)": "a Windows library (.dll) — code meant to "
                                     "be loaded by other programs",
            "Linux program (ELF)":  "a Linux program",
        }.get(self.fmt, f"a {self.fmt} file")
        bit = f"{self.bits}-bit " if self.bits else ""
        s.append(f"This file is {kind}, built for {bit}{self.arch}.")

        if self.compile_time:
            s.append("It was compiled on "
                     f"{self.compile_time.strftime('%B %d, %Y')}.")

        # 2) capabilities in a flowing sentence
        caps = self.capabilities()
        cap_titles = [t for t, _, _ in caps]
        if cap_titles:
            nice = [c.split(" / ")[0].split(" (")[0].lower() for c in cap_titles]
            if len(nice) == 1:
                joined = nice[0]
            else:
                joined = ", ".join(nice[:-1]) + " and " + nice[-1]
            s.append(f"Based on the functions it imports and the text inside "
                     f"it, this program can likely handle {joined}.")
        else:
            s.append("It doesn't show the common fingerprints for things like "
                     "networking, file access, or spying — so it's probably "
                     "simple, OR it's packed/obfuscated to hide them.")

        # 3) a risk-flavoured note when several worrying caps line up
        worrying = {"Networking / Internet", "Memory Injection",
                    "Anti-Debugging / Evasion", "Persistence / Startup",
                    "Keyboard / Mouse Watching", "Loads Code at Runtime"}
        overlap = worrying.intersection(cap_titles)
        if len(overlap) >= 3:
            s.append("⚠ Heads-up: it combines several behaviours often seen in "
                     "malware (e.g. networking + hiding + persistence). That's "
                     "not proof it's malicious, but treat it with caution.")

        # 4) interesting strings: URLs / IP addresses
        urls, ips = self._notable_strings()
        if urls:
            shown = ", ".join(urls[:4])
            s.append(f"It contains web addresses such as: {shown}.")
        if ips:
            s.append("It also contains hard-coded IP addresses: "
                     f"{', '.join(ips[:4])}.")

        # 5) size of its borrowed-functions surface
        if self.imports:
            s.append(f"It borrows {len(self.imports)} functions from the "
                     "operating system (see the Imports tab for what each does).")

        s.append("Remember: this is a best-effort summary from looking at the "
                 "file without running it. Use it as a starting point.")
        return " ".join(s)

    # -- public: exportable reports ----------------------------------------
    def _report_data(self):
        """Run the analysis pieces a report needs and return them."""
        insns = self.analyze_code(4000)
        caps = self.capabilities()
        urls, ips = self._notable_strings()
        return insns, caps, urls, ips

    def report_text(self):
        """A complete plain-text report of everything EZ-RE found."""
        insns, caps, urls, ips = self._report_data()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        L = []
        bar = "=" * 70
        L.append(bar)
        L.append(f"EZ-RE ANALYSIS REPORT  -  {self.name}")
        L.append(f"Generated {now}")
        L.append(bar)
        L.append("")
        L.append("PLAIN-ENGLISH SUMMARY")
        L.append("-" * 70)
        L.append(self.plain_summary())
        L.append("")
        L.append("OVERVIEW")
        L.append("-" * 70)
        for k, v in self.summary_lines():
            L.append(f"  {k:38}: {v}")
        L.append("")
        if self.sections:
            L.append("SECTIONS")
            L.append("-" * 70)
            for s in self.sections:
                flags = ("R" if s["read"] else "-") + \
                        ("W" if s["write"] else "-") + \
                        ("X" if s["exec"] else "-")
                L.append(f"  {s['name']:10} {flags}  at 0x{s['vaddr']:x}  "
                         f"({s['vsize']:,} bytes)")
            L.append("")
        L.append("WHAT IT CAN DO (capabilities)")
        L.append("-" * 70)
        if caps:
            for title, desc, hits in caps:
                L.append(f"  * {title}")
                L.append(f"      {desc}")
                L.append(f"      evidence: {', '.join(hits)}")
        else:
            L.append("  (no common capability fingerprints found)")
        L.append("")
        if urls or ips:
            L.append("NOTABLE STRINGS")
            L.append("-" * 70)
            for u in urls[:30]:
                L.append(f"  URL: {u}")
            for ip in ips[:30]:
                L.append(f"  IP : {ip}")
            L.append("")
        L.append(f"FUNCTIONS DETECTED ({len(self.functions)})")
        L.append("-" * 70)
        for f in self.functions:
            L.append(f"  0x{f['start']:x}  {f['name']:34} "
                     f"({f['count']} instructions)")
        L.append("")
        L.append(f"IMPORTS ({len(self.imports)})")
        L.append("-" * 70)
        for imp in self.imports:
            dll, fn = imp.split("!", 1) if "!" in imp else ("?", imp)
            desc = explain_api(fn)
            uses = len(self.xrefs.get(imp, []))
            tail = f"  [{desc}]" if desc else ""
            useinfo = f"  (called {uses}x)" if uses else ""
            L.append(f"  {dll:18} {fn}{useinfo}{tail}")
        L.append("")
        L.append(f"DISASSEMBLY  (first {len(insns)} instructions, by function)")
        L.append("-" * 70)
        cur = None
        for insn in insns:
            if insn.get("func_start") != cur:
                cur = insn.get("func_start")
                L.append("")
                L.append(f"  ----- {self.function_name(cur)} "
                         f"(0x{cur:x}) -----")
            tag = ""
            if insn.get("calls_import"):
                tag = f"   ; calls {insn['calls_import'].split('!')[-1]}"
            L.append(f"    0x{insn['addr']:<10x} {insn['text']:34} "
                     f"; {insn['explain']}{tag}")
        L.append("")
        L.append(bar)
        L.append("Report by EZ-RE. Static best-effort analysis - not certainty.")
        L.append(bar)
        return "\n".join(L)

    def report_html(self):
        """A styled, self-contained HTML report (no external files needed)."""
        import html as _html
        insns, caps, urls, ips = self._report_data()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        e = _html.escape

        def rows(pairs):
            return "".join(
                f"<tr><td class='k'>{e(str(k))}</td>"
                f"<td class='v'>{e(str(v))}</td></tr>" for k, v in pairs)

        cap_html = ""
        if caps:
            for title, desc, hits in caps:
                cap_html += (f"<div class='cap'><b>{e(title)}</b><br>"
                             f"<span class='desc'>{e(desc)}</span><br>"
                             f"<span class='ev'>evidence: {e(', '.join(hits))}"
                             f"</span></div>")
        else:
            cap_html = "<p>No common capability fingerprints found.</p>"

        func_html = "".join(
            f"<tr><td class='mono'>0x{f['start']:x}</td>"
            f"<td class='mono'>{e(f['name'])}</td>"
            f"<td>{f['count']}</td></tr>" for f in self.functions)

        imp_html = ""
        for imp in self.imports:
            dll, fn = imp.split("!", 1) if "!" in imp else ("?", imp)
            desc = explain_api(fn)
            uses = len(self.xrefs.get(imp, []))
            imp_html += (f"<tr><td class='mono'>{e(dll)}</td>"
                         f"<td class='mono'>{e(fn)}</td>"
                         f"<td>{uses or ''}</td>"
                         f"<td class='desc'>{e(desc)}</td></tr>")

        str_html = ""
        if urls or ips:
            for u in urls[:30]:
                str_html += f"<div class='mono'>URL &nbsp;{e(u)}</div>"
            for ip in ips[:30]:
                str_html += f"<div class='mono'>IP &nbsp;&nbsp;{e(ip)}</div>"

        disasm_html = []
        cur = None
        for insn in insns:
            if insn.get("func_start") != cur:
                cur = insn.get("func_start")
                disasm_html.append(
                    f"<div class='fn'>▸ {e(self.function_name(cur))} "
                    f"<span class='mono dim'>(0x{cur:x})</span></div>")
            cls = ("call" if insn["is_call"] else "ret" if insn["is_ret"]
                   else "jump" if insn["is_jump"] else "")
            tag = ""
            if insn.get("calls_import"):
                tag = (f" <span class='callimp'>; calls "
                       f"{e(insn['calls_import'].split('!')[-1])}()</span>")
            disasm_html.append(
                f"<div class='ins {cls}'>"
                f"<span class='addr'>0x{insn['addr']:x}</span>"
                f"<span class='asm'>{e(insn['text'])}</span>"
                f"<span class='exp'>{e(insn['explain'])}{tag}</span></div>")

        return _HTML_TEMPLATE.format(
            name=e(self.name), now=e(now),
            summary=e(self.plain_summary()),
            overview=rows(self.summary_lines()),
            caps=cap_html,
            funcs=func_html, nfuncs=len(self.functions),
            imports=imp_html, nimports=len(self.imports),
            strings=str_html or "<p>None found.</p>",
            disasm="".join(disasm_html), ninsns=len(insns))

    def _notable_strings(self):
        """Pull URLs and IPv4 addresses out of the extracted strings."""
        url_re = re.compile(r"https?://[^\s\"'<>]{4,80}")
        ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        urls, ips = [], []
        for _off, text in self.strings():
            for u in url_re.findall(text):
                if u not in urls:
                    urls.append(u)
            for ip in ip_re.findall(text):
                parts = [int(p) for p in ip.split(".")]
                if not all(0 <= p <= 255 for p in parts) or ip in ips:
                    continue
                # drop noise: loopback/broadcast, and version-number-looking
                # values such as "6.0.0.0" (several zero octets).
                if ip in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                    continue
                if parts.count(0) >= 2:
                    continue
                ips.append(ip)
            if len(urls) > 30 and len(ips) > 30:
                break
        return urls, ips


_HTML_TEMPLATE = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>EZ-RE report - {name}</title>
<style>
  body {{ background:#1e1f2b; color:#e6e6f0; font-family:Segoe UI,Arial,sans-serif;
          margin:0; padding:0 0 60px; }}
  header {{ background:#262838; padding:22px 32px; border-bottom:2px solid #7c9cff; }}
  header h1 {{ margin:0; color:#7c9cff; font-size:22px; }}
  header .sub {{ color:#9aa0c0; font-size:13px; margin-top:4px; }}
  .wrap {{ max-width:1000px; margin:0 auto; padding:0 24px; }}
  h2 {{ color:#7c9cff; border-bottom:1px solid #33364a; padding-bottom:6px;
        margin-top:34px; }}
  .summary {{ background:#262838; border-left:4px solid #7c9cff; padding:16px 18px;
              border-radius:6px; line-height:1.5; }}
  table {{ border-collapse:collapse; width:100%; margin-top:8px; }}
  td, th {{ text-align:left; padding:5px 10px; border-bottom:1px solid #2c2e3e;
            vertical-align:top; font-size:13px; }}
  th {{ color:#7c9cff; }}
  td.k {{ color:#9aa0c0; width:38%; }}
  td.v {{ color:#e6e6f0; font-weight:600; }}
  .mono {{ font-family:Consolas,monospace; }}
  .dim {{ color:#9aa0c0; }}
  .desc {{ color:#cfd2e6; }}
  .ev {{ color:#9aa0c0; font-family:Consolas,monospace; font-size:12px; }}
  .cap {{ background:#262838; border-left:3px solid #ffcc66; padding:10px 14px;
          margin:8px 0; border-radius:5px; }}
  .cap b {{ color:#ffcc66; }}
  .fn {{ margin:14px 0 4px; color:#7cd0ff; font-weight:700;
         font-family:Consolas,monospace; }}
  .ins {{ font-family:Consolas,monospace; font-size:12.5px; display:flex;
          gap:14px; padding:1px 0 1px 18px; }}
  .ins .addr {{ color:#9aa0c0; width:130px; flex:none; }}
  .ins .asm {{ color:#e6e6f0; width:300px; flex:none; }}
  .ins .exp {{ color:#9aa0c0; }}
  .ins.jump .asm {{ color:#ffcc66; }}
  .ins.call .asm {{ color:#7cd0ff; }}
  .ins.ret  .asm {{ color:#ff7a85; }}
  .callimp {{ color:#7cd0ff; }}
  .note {{ color:#9aa0c0; font-size:12px; }}
  footer {{ text-align:center; color:#9aa0c0; margin-top:40px; font-size:12px; }}
</style></head><body>
<header>
  <h1>&#128269; EZ-RE Analysis Report</h1>
  <div class="sub">{name} &nbsp;&bull;&nbsp; generated {now}</div>
</header>
<div class="wrap">
  <h2>Plain-English summary</h2>
  <div class="summary">{summary}</div>

  <h2>Overview</h2>
  <table>{overview}</table>

  <h2>What it can do</h2>
  {caps}

  <h2>Notable strings (URLs &amp; IPs)</h2>
  {strings}

  <h2>Functions detected ({nfuncs})</h2>
  <table><tr><th>Address</th><th>Name</th><th>Instructions</th></tr>{funcs}</table>

  <h2>Imports ({nimports})</h2>
  <table><tr><th>Library</th><th>Function</th><th>Used</th><th>What it does</th></tr>
  {imports}</table>

  <h2>Disassembly (first {ninsns} instructions, grouped by function)</h2>
  {disasm}

  <footer>Made with EZ-RE &mdash; static best-effort analysis, not certainty.</footer>
</div></body></html>"""


if __name__ == "__main__":          # tiny self-test from the command line
    import sys
    if len(sys.argv) < 2:
        print("usage: python analyzer.py <file>")
        raise SystemExit(1)
    a = BinaryAnalysis(sys.argv[1])
    for k, v in a.summary_lines():
        print(f"{k:40}: {v}")
    print("\nCapabilities:")
    for t, d, hits in a.capabilities():
        print(f"  [{t}] {d}  (matched: {', '.join(hits)})")
    print("\nFirst 10 instructions:")
    for i, insn in enumerate(a.disassemble(max_instructions=10)):
        print(f"  0x{insn['addr']:x}: {insn['text']:30} ; {insn['explain']}")
