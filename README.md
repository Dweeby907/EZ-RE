# EZ-RE — Easy Reverse Engineering

A friendly, point-and-click tool for peeking inside programs (`.exe`, `.dll`,
and other binaries) **without needing to read assembly**. Think of it as a
tiny, beginner-friendly cousin of Ghidra.

## How to use it (the easy way)

1. Go to the `dist` folder.
2. Double-click **`EZ-RE.exe`**.
3. Click **“Open a program…”** (top right) and pick any `.exe` or `.dll`.
4. Browse the tabs:

| Tab | What it shows |
|-----|---------------|
| **Overview** | The basic facts: type, CPU, when it was built, its sections — plus a built-in **glossary** at the bottom defining every term. |
| **What it can do** | Plain-English capabilities — does it use the network? files? camera? Each one lists the evidence behind it. |
| **Code (assembly)** | The actual CPU instructions, **grouped into the functions they belong to** (click a ▸ to fold/unfold). Every line is translated into English; **click any line** for a full breakdown: what it does, which CPU registers it touches and what each is for, and its raw bytes. Has a **search box** and **follow-the-flow** links. |
| **Pseudo-code** | A readable, **C-like approximation** of each function (pick one on the left). Turns the assembly into `if (...) goto ...`, `eax = CreateFile(...)`, `dst = src`, etc. — far easier to follow than raw asm. |
| **Text inside** | Readable words/strings hidden in the file (with a live filter box). |
| **Imports** | The Windows/OS functions the program borrows — **each known one explained in plain English**. Underlined names are actually *called* in the code; **click one to jump to the exact instruction that calls it**. |
| **Hex** | The raw bytes (first 64 KB). |

Every tab also has an **ℹ info banner** at the top telling you, in one line,
what you're looking at.

### 📝 The "Summarize" button (top bar)

Click **Summarize** at any time and EZ-RE writes a short, plain-English
paragraph describing what the whole program probably is and does — its type,
what it can do, any web addresses or IPs baked into it, and a caution flag if
it combines behaviours often seen in malware. It's an educated guess from
inspecting the file (without running it), so treat it as a starting point.

### 💾 The "Export report" button (top bar)

Saves a complete report of everything EZ-RE found to a file you can keep or
share. Pick the format in the save dialog:

- **HTML** (recommended) — a styled, self-contained page (summary, overview,
  capabilities, notable strings, the full function list, every import with its
  description, and the disassembly grouped by function). Opens in any browser;
  no internet or extra files needed.
- **Text** — the same content as a plain `.txt`.

After saving it offers to open the report for you.

### Functions in the Code tab

EZ-RE detects where functions begin (from the entry point, exported names, the
targets of `call` instructions, and common function prologues) and groups the
disassembly accordingly. Known functions get their real exported name; others
are labelled `sub_<address>`. This is best-effort static analysis, so the
grouping is a strong guide rather than a guarantee.

### Searching and following the code

- **Search box** (top of the Code tab) — type anything and press Enter, or use
  **Next ▶ / ◀ Prev**, to jump between matching lines. It matches the address,
  the assembly, *and* the plain-English explanation, so you can search for
  ideas like "compare" or "stack" — not just exact mnemonics. It also finds
  function names.
- **Follow jumps & calls** — when you click an instruction that jumps or calls
  somewhere *inside* this program, the explainer panel shows a clickable
  **"▶ go to where this jump/call lands"** link. Click it to hop straight to
  the target instruction (and the function it lives in). Combined with clicking
  imports to jump to their call-sites, you can trace the program's flow without
  touching a single hex address by hand.

### Light or dark

Use the **☀ Light / 🌙 Dark** button in the top bar to switch colour themes at
any time. Your loaded file stays put.

The `.exe` is fully self-contained — you can copy it anywhere or send it to
another Windows PC and it'll just run. No Python needed.

## Reading the "Code" tab

Lines are colour-coded so you can follow the flow:

- 🟡 **yellow** = a *jump* (the program goes somewhere else)
- 🔵 **blue** = a *call* (the program runs a function and comes back)
- 🔴 **red** = a *return* (a function finishes)

## The "What it can do" tab is clues, not proof

Capabilities are educated guesses based on which system functions and text are
inside the file. Plenty of perfectly safe programs use the network or read
files. Use it as a starting point, not a verdict.

---

## For developers / rebuilding

Two source files:

- `analyzer.py` — the analysis engine (PE/ELF parsing, capability detection,
  string extraction, Capstone disassembly + plain-English annotations). Has a
  command-line self-test: `python analyzer.py some_file.exe`.
- `ezre_gui.py` — the Tkinter GUI.

### Run from source
```
pip install -r requirements.txt
python ezre_gui.py
```

### Rebuild the .exe
Just double-click **`build.bat`**, or run:
```
pyinstaller --noconfirm --onefile --windowed --name "EZ-RE" --collect-all capstone --hidden-import pefile ezre_gui.py
```
The fresh exe lands in `dist\EZ-RE.exe`.

## The Pseudo-code tab (honest scope)

The Pseudo-code tab is a **pattern-based approximation**, not a true
decompiler. It rewrites each instruction into a C-like line and recognises
common shapes (calls, compares + branches, loops, returns), which makes the
*structure* of a function readable. It has no data-flow or type analysis, so:

- register names (`eax`, `rcx`, …) appear as-is instead of real variable names,
- instructions it doesn't model show up as `// comment` lines,
- it's a faithful **sketch**, not guaranteed-correct source.

For "I can't read assembly," that sketch is usually enough to follow what a
function does. For exact behaviour, cross-check the **Code** tab.

## Honest limitations

- It's a **disassembler + analyzer with a pseudo-code sketch**, not a full
  decompiler. It won't reconstruct clean, compilable C the way Ghidra does.
- The "Code"/"Pseudo-code" tabs cover the main code section (up to 4000
  instructions) using linear disassembly.
- **Windows PE** (32-bit and 64-bit) is best supported: headers, sections,
  imports, exports, function detection, and import cross-references all work.
- **ELF (Linux)** support now parses the header, sections, picks `.text` for
  disassembly, and reads imported names from the dynamic symbol table.

It's a solid foundation that keeps growing.
