"""
EZ-RE  -  Easy Reverse Engineering
==================================
A friendly, point-and-click tool for peeking inside programs (.exe / .dll /
Linux binaries) WITHOUT needing to read assembly.

Open a file and you get:
  * Overview      - what it is, in plain English
  * What it can do - capabilities (network? files? camera?) explained
  * Code          - the assembly, with every line translated to English
  * Text inside   - readable strings hidden in the file
  * Imports       - the Windows/OS functions it borrows
  * Hex           - the raw bytes

Run:  python ezre_gui.py
"""

import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from analyzer import BinaryAnalysis, explain_api, GLOSSARY


# ---- colour themes --------------------------------------------------------
# Two palettes; apply_palette() swaps the module-level names the whole GUI
# reads, so rebuilding the window re-themes everything.
DARK = dict(
    BG="#1e1f2b", PANEL="#262838", ACCENT="#7c9cff", TEXT="#e6e6f0",
    MUTED="#9aa0c0", GOOD="#5fd68a", WARN="#ffcc66", DANGER="#ff7a85",
    CODE_BG="#15161f", JUMP_C="#ffcc66", CALL_C="#7cd0ff", RET_C="#ff7a85",
    BANNER="#20222e", SEL_FG="#101018", TIP_BG="#0f1018",
)
LIGHT = dict(
    BG="#f4f5fa", PANEL="#e7e9f3", ACCENT="#3a5bd9", TEXT="#1a1c28",
    MUTED="#5a6080", GOOD="#1f9d57", WARN="#b5790a", DANGER="#d23b48",
    CODE_BG="#ffffff", JUMP_C="#b5790a", CALL_C="#1668b0", RET_C="#d23b48",
    BANNER="#dfe2f0", SEL_FG="#ffffff", TIP_BG="#2a2c3a",
)

# initialise the live names from the dark palette
BG = PANEL = ACCENT = TEXT = MUTED = GOOD = WARN = DANGER = CODE_BG = ""
JUMP_C = CALL_C = RET_C = BANNER = SEL_FG = TIP_BG = ""


def apply_palette(palette):
    """Copy a palette dict into the module-level colour names."""
    globals().update(palette)


apply_palette(DARK)


class Tooltip:
    """Simple hover tooltip for any tkinter widget."""

    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _=None):
        if self.tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(self.tip, text=self.text, bg=TIP_BG, fg="#e6e6f0",
                       relief="solid", borderwidth=1, justify="left",
                       font=("Segoe UI", 9), padx=8, pady=5, wraplength=380)
        lbl.pack()

    def _hide(self, _=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


def banner(parent, text):
    """A muted one-line 'what this tab is' strip at the top of a tab."""
    lbl = tk.Label(parent, text="ℹ  " + text, bg=BANNER, fg=MUTED,
                   anchor="w", justify="left", font=("Segoe UI", 9),
                   padx=12, pady=6, wraplength=1100)
    lbl.pack(fill="x", padx=6, pady=(6, 0))
    return lbl


class EZREApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("EZ-RE  -  Easy Reverse Engineering")
        self.geometry("1180x760")
        self.minsize(900, 600)
        self.configure(bg=BG)

        self.analysis = None
        self.theme = "dark"
        self._build_ui()

    # ------------------------------------------------------------------ ui root
    def _build_ui(self):
        """(Re)build the whole window — used on start and on theme switch."""
        for child in self.winfo_children():
            child.destroy()
        self.configure(bg=BG)
        self._build_style()
        self._build_topbar()
        self._build_tabs()
        self._build_statusbar()
        if self.analysis:
            self._render_all()
        else:
            self._show_welcome()

    def toggle_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        apply_palette(LIGHT if self.theme == "light" else DARK)
        self._build_ui()

    # ------------------------------------------------------------------ style
    def _build_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                        padding=(16, 8), font=("Segoe UI", 10))
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", ACCENT)])
        style.configure("TFrame", background=BG)
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, borderwidth=0, rowheight=24)
        style.configure("Treeview.Heading", background=CODE_BG,
                        foreground=ACCENT, font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", ACCENT)],
                  foreground=[("selected", SEL_FG)])

    # ------------------------------------------------------------------ topbar
    def _build_topbar(self):
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=16, pady=(14, 6))

        title = tk.Label(bar, text="🔍  EZ-RE", bg=BG, fg=ACCENT,
                         font=("Segoe UI", 20, "bold"))
        title.pack(side="left")
        sub = tk.Label(bar, text="Easy Reverse Engineering",
                       bg=BG, fg=MUTED, font=("Segoe UI", 11))
        sub.pack(side="left", padx=(10, 0), pady=(8, 0))

        openbtn = tk.Button(bar, text="📂  Open a program…",
                            command=self.open_file,
                            bg=ACCENT, fg=SEL_FG, relief="flat",
                            font=("Segoe UI Semibold", 11),
                            activebackground=ACCENT, cursor="hand2",
                            padx=16, pady=8)
        openbtn.pack(side="right")
        Tooltip(openbtn, "Pick any .exe, .dll, or other program file and "
                         "EZ-RE will take it apart and explain it.")

        self.sumbtn = tk.Button(bar, text="📝  Summarize",
                                command=self.show_summary,
                                bg=PANEL, fg=TEXT, relief="flat",
                                font=("Segoe UI Semibold", 11),
                                activebackground="#33364a", cursor="hand2",
                                padx=14, pady=8, state="disabled")
        self.sumbtn.pack(side="right", padx=(0, 10))
        Tooltip(self.sumbtn, "Write a plain-English paragraph describing what "
                             "this whole program probably does.")

        self.expbtn = tk.Button(bar, text="💾  Export report",
                                command=self.export_report,
                                bg=PANEL, fg=TEXT, relief="flat",
                                font=("Segoe UI Semibold", 11),
                                activebackground="#33364a", cursor="hand2",
                                padx=14, pady=8, state="disabled")
        self.expbtn.pack(side="right", padx=(0, 10))
        Tooltip(self.expbtn, "Save a full report (HTML or text) of everything "
                             "found here, to read or share later.")

        themebtn = tk.Button(bar,
                             text="☀  Light" if self.theme == "dark" else "🌙  Dark",
                             command=self.toggle_theme,
                             bg=PANEL, fg=TEXT, relief="flat",
                             font=("Segoe UI Semibold", 11),
                             activebackground="#33364a", cursor="hand2",
                             padx=14, pady=8)
        themebtn.pack(side="right", padx=(0, 10))
        Tooltip(themebtn, "Switch between dark and light colour themes.")

    # ------------------------------------------------------------------ tabs
    def _build_tabs(self):
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=16, pady=6)

        self.tab_overview = ttk.Frame(self.nb)
        self.tab_caps     = ttk.Frame(self.nb)
        self.tab_code     = ttk.Frame(self.nb)
        self.tab_pseudo   = ttk.Frame(self.nb)
        self.tab_strings  = ttk.Frame(self.nb)
        self.tab_imports  = ttk.Frame(self.nb)
        self.tab_hex      = ttk.Frame(self.nb)

        self.nb.add(self.tab_overview, text="  Overview  ")
        self.nb.add(self.tab_caps,     text="  What it can do  ")
        self.nb.add(self.tab_code,     text="  Code (assembly)  ")
        self.nb.add(self.tab_pseudo,   text="  Pseudo-code  ")
        self.nb.add(self.tab_strings,  text="  Text inside  ")
        self.nb.add(self.tab_imports,  text="  Imports  ")
        self.nb.add(self.tab_hex,      text="  Hex  ")

        self._build_overview_tab()
        self._build_caps_tab()
        self._build_code_tab()
        self._build_pseudo_tab()
        self._build_strings_tab()
        self._build_imports_tab()
        self._build_hex_tab()

    def _scrolled_text(self, parent, wrap="none", **kw):
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill="both", expand=True, padx=6, pady=6)
        yscroll = tk.Scrollbar(frame)
        yscroll.pack(side="right", fill="y")
        txt = tk.Text(frame, bg=CODE_BG, fg=TEXT, insertbackground=TEXT,
                      relief="flat", wrap=wrap, yscrollcommand=yscroll.set,
                      font=("Cascadia Mono", 10), padx=10, pady=8, **kw)
        txt.pack(side="left", fill="both", expand=True)
        yscroll.config(command=txt.yview)
        return txt

    # -- Overview ----------------------------------------------------------
    def _build_overview_tab(self):
        banner(self.tab_overview,
               "The basic ID card of this file — what it is, what CPU it's "
               "for, when it was built, and the regions ('sections') inside "
               "it. A glossary of the terms is at the bottom.")
        self.ov_text = self._scrolled_text(self.tab_overview, wrap="word")
        self.ov_text.tag_configure("h", foreground=ACCENT,
                                   font=("Segoe UI", 14, "bold"))
        self.ov_text.tag_configure("key", foreground=MUTED,
                                   font=("Cascadia Mono", 10))
        self.ov_text.tag_configure("val", foreground=TEXT,
                                   font=("Cascadia Mono", 10, "bold"))
        self.ov_text.tag_configure("warn", foreground=WARN,
                                   font=("Segoe UI", 10))
        self.ov_text.configure(state="disabled")

    # -- Capabilities ------------------------------------------------------
    def _build_caps_tab(self):
        banner(self.tab_caps,
               "A plain-English list of things this program is CAPABLE of "
               "(networking, file access, spying on keys…), based on the "
               "system functions and text inside it. Clues, not proof.")
        self.caps_text = self._scrolled_text(self.tab_caps, wrap="word")
        self.caps_text.tag_configure("h", foreground=ACCENT,
                                     font=("Segoe UI", 15, "bold"))
        self.caps_text.tag_configure("cap", foreground=WARN,
                                     font=("Segoe UI", 12, "bold"))
        self.caps_text.tag_configure("desc", foreground=TEXT,
                                     font=("Segoe UI", 11))
        self.caps_text.tag_configure("hit", foreground=MUTED,
                                     font=("Cascadia Mono", 9))
        self.caps_text.tag_configure("good", foreground=GOOD,
                                     font=("Segoe UI", 12))
        self.caps_text.configure(state="disabled")

    # -- Code --------------------------------------------------------------
    def _build_code_tab(self):
        banner(self.tab_code,
               "The program's actual CPU instructions, GROUPED into the "
               "functions they belong to (click a ▸ function to fold/unfold). "
               "Colours: yellow = jump, blue = call, red = return.  "
               "👉 CLICK any line for a full explanation below.")

        # search bar
        sb = tk.Frame(self.tab_code, bg=BG)
        sb.pack(fill="x", padx=6, pady=(4, 0))
        tk.Label(sb, text="🔎 Search code:", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        self.code_search = tk.Entry(sb, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                                    relief="flat", font=("Cascadia Mono", 10),
                                    width=34)
        self.code_search.pack(side="left", padx=8, ipady=3)
        self.code_search.bind("<Return>", lambda e: self._search_code(1))
        self.code_search.bind("<Shift-Return>", lambda e: self._search_code(-1))
        for txt, step in (("◀ Prev", -1), ("Next ▶", 1)):
            tk.Button(sb, text=txt, command=lambda s=step: self._search_code(s),
                      bg=PANEL, fg=TEXT, relief="flat", cursor="hand2",
                      font=("Segoe UI", 9), padx=10, pady=2).pack(side="left",
                                                                  padx=(0, 6))
        self.code_search_info = tk.Label(sb, text="", bg=BG, fg=MUTED,
                                         font=("Segoe UI", 9))
        self.code_search_info.pack(side="left", padx=6)
        tk.Label(sb, text="(matches address, assembly, or the explanation)",
                 bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(side="right")

        cols = ("addr", "asm", "explain")
        frame = tk.Frame(self.tab_code, bg=BG)
        frame.pack(fill="both", expand=True, padx=6, pady=6)
        yscroll = tk.Scrollbar(frame)
        yscroll.pack(side="right", fill="y")
        self.code_tree = ttk.Treeview(frame, columns=cols, show="tree headings",
                                      yscrollcommand=yscroll.set)
        self.code_tree.heading("#0", text="Function")
        self.code_tree.heading("addr", text="Address")
        self.code_tree.heading("asm", text="Assembly")
        self.code_tree.heading("explain", text="What it means")
        self.code_tree.column("#0", width=230, anchor="w", stretch=False)
        self.code_tree.column("addr", width=120, anchor="w")
        self.code_tree.column("asm", width=300, anchor="w")
        self.code_tree.column("explain", width=540, anchor="w")
        self.code_tree.pack(side="left", fill="both", expand=True)
        yscroll.config(command=self.code_tree.yview)
        self.code_tree.tag_configure("func", foreground=ACCENT,
                                     font=("Cascadia Mono", 10, "bold"))

        self.code_tree.tag_configure("jump", foreground=JUMP_C)
        self.code_tree.tag_configure("call", foreground=CALL_C)
        self.code_tree.tag_configure("ret", foreground=RET_C)
        self.code_tree.tag_configure("norm", foreground=TEXT)

        # store each row's instruction dict so we can explain it on click
        self._insn_by_iid = {}
        self.code_tree.bind("<<TreeviewSelect>>", self._on_code_select)

        # the detail panel under the list
        detail_wrap = tk.Frame(self.tab_code, bg=PANEL)
        detail_wrap.pack(fill="x", padx=6, pady=(0, 6))
        tk.Label(detail_wrap, text="🔎  Line explainer",
                 bg=PANEL, fg=ACCENT, anchor="w",
                 font=("Segoe UI Semibold", 10)).pack(fill="x", padx=10,
                                                      pady=(6, 0))
        self.code_detail = tk.Text(detail_wrap, height=9, bg=PANEL, fg=TEXT,
                                   relief="flat", wrap="word",
                                   font=("Segoe UI", 10), padx=10, pady=6)
        self.code_detail.pack(fill="x")
        self.code_detail.tag_configure("head", foreground=ACCENT,
                                       font=("Segoe UI Semibold", 10))
        self.code_detail.tag_configure("body", foreground=TEXT,
                                       font=("Segoe UI", 10))
        self.code_detail.tag_configure("mono", foreground=GOOD,
                                       font=("Cascadia Mono", 10))
        self.code_detail.tag_configure("link", foreground=CALL_C,
                                       underline=True,
                                       font=("Segoe UI Semibold", 10))
        self._set_code_detail_hint()

    def _set_code_detail_hint(self):
        self.code_detail.configure(state="normal")
        self.code_detail.delete("1.0", "end")
        self.code_detail.insert("end",
            "Click any instruction above and I'll explain exactly what it does, "
            "which CPU registers it touches, and what they're for.", "body")
        self.code_detail.configure(state="disabled")

    def _on_code_select(self, _event=None):
        sel = self.code_tree.selection()
        if not sel:
            return
        insn = self._insn_by_iid.get(sel[0])
        if not insn:
            # a function header was clicked — describe the function instead
            kids = self.code_tree.get_children(sel[0])
            name = self.code_tree.item(sel[0], "text").lstrip("▸ ")
            self.code_detail.configure(state="normal")
            self.code_detail.delete("1.0", "end")
            self.code_detail.insert("end", "Function:  ", "head")
            self.code_detail.insert("end", f"{name}\n", "mono")
            self.code_detail.insert("end", "Contains:  ", "head")
            self.code_detail.insert("end",
                f"{len(kids)} instructions. Click the ▸ to fold/unfold it, "
                "then click any line inside for a full explanation.\n", "body")
            self.code_detail.configure(state="disabled")
            return
        parts = BinaryAnalysis.explain_in_detail(insn)
        self.code_detail.configure(state="normal")
        self.code_detail.delete("1.0", "end")
        for heading, body in parts:
            self.code_detail.insert("end", f"{heading}:  ", "head")
            tag = "mono" if heading in ("Instruction", "Raw bytes") else "body"
            self.code_detail.insert("end", f"{body}\n", tag)
        # offer a clickable jump if this instruction targets code we have
        tgt = insn.get("code_target")
        if tgt is not None and tgt in getattr(self, "_iid_by_addr", {}):
            where = self.analysis.function_name(
                self._insn_by_iid[self._iid_by_addr[tgt]].get("func_start", tgt))
            verb = "call" if insn["is_call"] else "jump"
            self.code_detail.insert("end", "Follow it:  ", "head")
            self.code_detail.tag_configure(
                "gotonow", foreground=CALL_C, underline=True,
                font=("Segoe UI Semibold", 10))
            self.code_detail.tag_bind("gotonow", "<Button-1>",
                                      lambda e, a=tgt: self._jump_to_addr(a))
            self.code_detail.tag_bind(
                "gotonow", "<Enter>",
                lambda e: self.code_detail.config(cursor="hand2"))
            self.code_detail.tag_bind(
                "gotonow", "<Leave>",
                lambda e: self.code_detail.config(cursor=""))
            self.code_detail.insert(
                "end", f"▶ go to where this {verb} lands "
                       f"(0x{tgt:x}, in {where})\n", "gotonow")
        self.code_detail.configure(state="disabled")

    # -- Pseudo-code -------------------------------------------------------
    def _build_pseudo_tab(self):
        banner(self.tab_pseudo,
               "A C-like APPROXIMATION of each function — easier to read than "
               "raw assembly. Pick a function on the left. This is a best-"
               "effort guess (no true decompiler), so treat it as a sketch.")
        body = tk.Frame(self.tab_pseudo, bg=BG)
        body.pack(fill="both", expand=True, padx=6, pady=6)

        # left: function chooser
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="y")
        tk.Label(left, text="Functions", bg=BG, fg=ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        lb_frame = tk.Frame(left, bg=BG)
        lb_frame.pack(fill="y", expand=True)
        lb_scroll = tk.Scrollbar(lb_frame)
        lb_scroll.pack(side="right", fill="y")
        self.pseudo_list = tk.Listbox(lb_frame, width=26, bg=PANEL, fg=TEXT,
                                      relief="flat", activestyle="none",
                                      selectbackground=ACCENT,
                                      selectforeground=SEL_FG,
                                      yscrollcommand=lb_scroll.set,
                                      font=("Cascadia Mono", 10),
                                      highlightthickness=0)
        self.pseudo_list.pack(side="left", fill="y", expand=True)
        lb_scroll.config(command=self.pseudo_list.yview)
        self.pseudo_list.bind("<<ListboxSelect>>", self._on_pseudo_select)

        # right: the pseudo-code
        self.pseudo_text = self._scrolled_text(body, wrap="none")
        self.pseudo_text.tag_configure("kw", foreground=ACCENT,
                                       font=("Cascadia Mono", 10, "bold"))
        self.pseudo_text.tag_configure("cmt", foreground=MUTED,
                                       font=("Cascadia Mono", 10))
        self.pseudo_text.tag_configure("lbl", foreground=WARN,
                                       font=("Cascadia Mono", 10))
        self.pseudo_text.tag_configure("fn", foreground=CALL_C,
                                       font=("Cascadia Mono", 10, "bold"))
        self.pseudo_text.configure(state="disabled")

    def _render_pseudo(self):
        self.pseudo_list.delete(0, "end")
        self._pseudo_starts = []
        for f in self.analysis.functions:
            self.pseudo_list.insert("end", f"{f['name']}  ({f['count']})")
            self._pseudo_starts.append(f["start"])
        if self._pseudo_starts:
            self.pseudo_list.selection_set(0)
            self._show_pseudo(self._pseudo_starts[0])

    def _on_pseudo_select(self, _event=None):
        sel = self.pseudo_list.curselection()
        if sel:
            self._show_pseudo(self._pseudo_starts[sel[0]])

    def _show_pseudo(self, start):
        code = self.analysis.pseudocode(start)
        kws = {"void", "if", "goto", "return", "while", "for", "else"}
        t = self.pseudo_text
        t.configure(state="normal")
        t.delete("1.0", "end")
        for line in code.split("\n"):
            stripped = line.strip()
            if stripped.startswith("//"):
                t.insert("end", line + "\n", "cmt")
            elif stripped.endswith(":") and stripped.startswith("loc_"):
                t.insert("end", line + "\n", "lbl")
            else:
                # colour the leading keyword if present
                first = stripped.split("(")[0].split(" ")[0]
                if first in kws:
                    indent = line[:len(line) - len(line.lstrip())]
                    t.insert("end", indent)
                    t.insert("end", first, "kw")
                    t.insert("end", line.lstrip()[len(first):] + "\n")
                else:
                    t.insert("end", line + "\n")
        t.configure(state="disabled")

    # -- Strings -----------------------------------------------------------
    def _build_strings_tab(self):
        banner(self.tab_strings,
               "Readable text hidden inside the file — error messages, URLs, "
               "file paths, settings. Often the fastest way to guess what a "
               "program does. The number on the left is where it sits in the file.")
        top = tk.Frame(self.tab_strings, bg=BG)
        top.pack(fill="x", padx=6, pady=(6, 0))
        tk.Label(top, text="Filter:", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        self.str_filter = tk.Entry(top, bg=PANEL, fg=TEXT,
                                   insertbackground=TEXT, relief="flat",
                                   font=("Cascadia Mono", 10), width=40)
        self.str_filter.pack(side="left", padx=8, ipady=3)
        self.str_filter.bind("<KeyRelease>", lambda e: self._render_strings())
        self.str_count = tk.Label(top, text="", bg=BG, fg=MUTED,
                                  font=("Segoe UI", 9))
        self.str_count.pack(side="right")

        self.str_text = self._scrolled_text(self.tab_strings)
        self.str_text.configure(state="disabled")

    # -- Imports -----------------------------------------------------------
    def _build_imports_tab(self):
        banner(self.tab_imports,
               "The ready-made functions this program borrows from Windows and "
               "other libraries. Each known one is explained in plain English "
               "to the right of its name — this tells you a LOT about behaviour.")
        self.imp_text = self._scrolled_text(self.tab_imports)
        self.imp_text.tag_configure("dll", foreground=ACCENT,
                                    font=("Cascadia Mono", 10, "bold"))
        self.imp_text.tag_configure("fn", foreground=TEXT,
                                    font=("Cascadia Mono", 10))
        self.imp_text.tag_configure("note", foreground=MUTED,
                                    font=("Segoe UI", 9))
        self.imp_text.configure(state="disabled")

    # -- Hex ---------------------------------------------------------------
    def _build_hex_tab(self):
        banner(self.tab_hex,
               "The raw bytes of the file. Left = position, middle = each byte "
               "as a hex number (00–ff), right = those bytes as text (dots are "
               "non-text bytes). This is the file at its most literal.")
        self.hex_text = self._scrolled_text(self.tab_hex)
        self.hex_text.configure(state="disabled")

    # ------------------------------------------------------------------ statusbar
    def _build_statusbar(self):
        self.status = tk.Label(self, text="Ready. Open a program to begin.",
                               bg=PANEL, fg=MUTED, anchor="w",
                               font=("Segoe UI", 9), padx=12, pady=5)
        self.status.pack(fill="x", side="bottom")

    def set_status(self, msg):
        self.status.config(text=msg)
        self.update_idletasks()

    # ------------------------------------------------------------------ welcome
    def _show_welcome(self):
        self._set_text(self.ov_text,
            [("👋  Welcome to EZ-RE\n\n", "h"),
             ("This tool opens a program and explains what's inside it — "
              "no assembly knowledge needed.\n\n", "desc" if False else "val"),
             ("Click  “Open a program…”  (top right) and pick any .exe, .dll, "
              "or other binary file.\n\n", "key"),
             ("Then look through the tabs:\n", "key"),
             ("   • Overview — the basic facts\n", "key"),
             ("   • What it can do — does it use the network, files, camera…\n", "key"),
             ("   • Code — the assembly, translated to English line by line\n", "key"),
             ("   • Pseudo-code — a readable C-like sketch of each function\n", "key"),
             ("   • Text inside — readable words hidden in the file\n", "key"),
             ("   • Imports — the system functions it relies on\n", "key"),
             ("   • Hex — the raw bytes\n", "key")])

    # ------------------------------------------------------------------ open
    def open_file(self):
        path = filedialog.askopenfilename(
            title="Pick a program to inspect",
            filetypes=[("Programs", "*.exe *.dll *.sys *.bin *.so *.o"),
                       ("All files", "*.*")])
        if not path:
            return
        self.set_status(f"Analysing {os.path.basename(path)} …")
        threading.Thread(target=self._analyse_worker, args=(path,),
                         daemon=True).start()

    def _analyse_worker(self, path):
        try:
            analysis = BinaryAnalysis(path)
        except Exception as e:
            self.after(0, lambda: messagebox.showerror(
                "Could not open file", f"Something went wrong:\n\n{e}"))
            self.after(0, lambda: self.set_status("Ready."))
            return
        self.analysis = analysis
        self.after(0, self._render_all)

    # ------------------------------------------------------------------ render
    def _render_all(self):
        a = self.analysis
        self.title(f"EZ-RE  -  {a.name}")
        self.sumbtn.config(state="normal")
        self.expbtn.config(state="normal")
        self._render_overview()
        self._render_caps()
        self.set_status(f"Loaded {a.name}.  Disassembling code…")
        # heavier renders deferred so the window stays responsive
        self.after(30, self._render_code)
        self.after(40, self._render_strings)
        self.after(50, self._render_imports)
        self.after(60, self._render_hex)
        self.after(70, self._render_pseudo)

    def show_summary(self):
        """Pop up a clean window with the written plain-English summary."""
        if not self.analysis:
            return
        text = self.analysis.plain_summary()
        win = tk.Toplevel(self)
        win.title(f"Plain-English summary — {self.analysis.name}")
        win.configure(bg=BG)
        win.geometry("640x420")
        tk.Label(win, text="📝  What this program probably does",
                 bg=BG, fg=ACCENT, font=("Segoe UI", 14, "bold"),
                 anchor="w").pack(fill="x", padx=18, pady=(16, 8))
        box = tk.Text(win, bg=CODE_BG, fg=TEXT, relief="flat", wrap="word",
                      font=("Segoe UI", 11), padx=16, pady=14)
        box.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        box.insert("end", text)
        box.configure(state="disabled")
        tk.Label(win, text="(A best-effort guess from inspecting the file — "
                           "not certainty.)", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(pady=(0, 10))

    def export_report(self):
        """Save a full HTML or text report to a file the user picks."""
        if not self.analysis:
            return
        default = os.path.splitext(self.analysis.name)[0] + "_EZ-RE_report.html"
        path = filedialog.asksaveasfilename(
            title="Save analysis report",
            initialfile=default,
            defaultextension=".html",
            filetypes=[("HTML report (recommended)", "*.html"),
                       ("Text report", "*.txt")])
        if not path:
            return
        self.set_status("Building report…")
        try:
            if path.lower().endswith(".txt"):
                content = self.analysis.report_text()
            else:
                content = self.analysis.report_html()
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        except Exception as e:
            messagebox.showerror("Export failed", f"Couldn't save report:\n\n{e}")
            self.set_status("Export failed.")
            return
        self.set_status(f"Report saved to {path}")
        if messagebox.askyesno("Report saved",
                               f"Saved to:\n{path}\n\nOpen it now?"):
            try:
                os.startfile(path)            # Windows: open in default app
            except Exception:
                pass

    def _set_text(self, widget, chunks):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for text, tag in chunks:
            widget.insert("end", text, tag)
        widget.configure(state="disabled")

    def _render_overview(self):
        a = self.analysis
        chunks = [("📄  Overview\n\n", "h")]
        for key, val in a.summary_lines():
            chunks.append((f"{key:38}", "key"))
            chunks.append((f"{val}\n", "val"))
        if a.sections:
            chunks.append(("\nSections (regions of the file)\n", "h"))
            for s in a.sections:
                flags = "".join([
                    "R" if s["read"] else "-",
                    "W" if s["write"] else "-",
                    "X" if s["exec"] else "-"])
                note = "  ← runnable code" if s["exec"] else ""
                chunks.append(
                    (f"   {s['name']:10} {flags}  "
                     f"at 0x{s['vaddr']:x}  ({s['vsize']:,} bytes){note}\n",
                     "key"))
            chunks.append(("   (flags: R = readable, W = writable, "
                           "X = contains runnable code)\n", "key"))
        if a.warnings:
            chunks.append(("\n⚠  Notes\n", "h"))
            for w in a.warnings:
                chunks.append((f"   {w}\n", "warn"))
        # built-in glossary so every term on this screen is defined
        chunks.append(("\n📖  Glossary\n", "h"))
        for term, meaning in GLOSSARY.items():
            chunks.append((f"   {term:14}", "val"))
            chunks.append((f"{meaning}\n", "key"))
        self._set_text(self.ov_text, chunks)

    def _render_caps(self):
        a = self.analysis
        caps = a.capabilities()
        chunks = [("🧭  What this program can do\n\n", "h")]
        if not caps:
            chunks.append(("I didn't spot any of the common capability "
                           "fingerprints. That usually means it's simple, "
                           "or it's packed/obfuscated.\n", "good"))
        else:
            chunks.append((f"Found {len(caps)} capabilities. Each is based on "
                           "the system functions and text inside the file:\n\n",
                           "desc"))
            for title, desc, hits in caps:
                chunks.append((f"●  {title}\n", "cap"))
                chunks.append((f"    {desc}\n", "desc"))
                chunks.append((f"    evidence: {', '.join(hits)}\n\n", "hit"))
        chunks.append(("\nReminder: capabilities are clues, not proof. Many "
                       "safe programs use the network or files too.\n", "hit"))
        self._set_text(self.caps_text, chunks)

    def _render_code(self):
        a = self.analysis
        self.code_tree.delete(*self.code_tree.get_children())
        self._insn_by_iid = {}
        self._iid_by_addr = {}
        self._func_node = {}        # function start addr -> parent iid
        self._code_rows = []        # (iid, searchable lowercase text) in order
        self._search_pos = -1
        self._set_code_detail_hint()
        n = 0
        cur_parent = ""
        cur_start = None
        for insn in a.analyze_code(max_instructions=4000):
            fs = insn.get("func_start")
            if fs != cur_start:
                cur_start = fs
                name = a.function_name(fs)
                cur_parent = self.code_tree.insert(
                    "", "end", text=f"▸ {name}",
                    values=(f"0x{fs:x}", "", ""), tags=("func",), open=False)
                self._func_node[fs] = cur_parent
                self._code_rows.append((cur_parent, name.lower()))
            tag = ("call" if insn["is_call"] else
                   "ret" if insn["is_ret"] else
                   "jump" if insn["is_jump"] else "norm")
            explain = insn["explain"]
            if insn.get("calls_import"):
                fn = insn["calls_import"].split("!", 1)[-1]
                explain = f"Calls {fn}() — {explain_api(fn) or 'an imported function'}"
            iid = self.code_tree.insert(
                cur_parent, "end",
                values=(f"0x{insn['addr']:x}", insn["text"], explain),
                tags=(tag,))
            self._insn_by_iid[iid] = insn
            self._iid_by_addr[insn["addr"]] = iid
            self._code_rows.append(
                (iid, f"0x{insn['addr']:x} {insn['text']} {explain}".lower()))
            n += 1
        self.set_status(f"Loaded {a.name}.  {len(a.functions)} functions, "
                        f"{n} instructions. Click a function to unfold it, or "
                        f"any line for a full explanation.")
        # imports may have been drawn before xrefs existed — refresh them
        if a.xrefs:
            self._render_imports()

    def _search_code(self, direction):
        """Find the next/previous code row matching the search box text."""
        query = self.code_search.get().strip().lower()
        rows = getattr(self, "_code_rows", [])
        if not query or not rows:
            self.code_search_info.config(text="")
            return
        matches = [i for i, (_iid, txt) in enumerate(rows) if query in txt]
        if not matches:
            self.code_search_info.config(text="no matches")
            return
        # advance from the current position in the chosen direction
        pos = getattr(self, "_search_pos", -1)
        following = [m for m in matches if (m > pos if direction > 0 else m < pos)]
        if following:
            target = following[0] if direction > 0 else following[-1]
        else:                       # wrap around
            target = matches[0] if direction > 0 else matches[-1]
        self._search_pos = target
        iid = rows[target][0]
        parent = self.code_tree.parent(iid)
        if parent:
            self.code_tree.item(parent, open=True)
        self.code_tree.selection_set(iid)
        self.code_tree.focus(iid)
        self.code_tree.see(iid)
        self._on_code_select()
        rank = matches.index(target) + 1
        self.code_search_info.config(text=f"{rank} / {len(matches)} matches")

    def _render_strings(self):
        a = self.analysis
        self._all_strings = a.strings()
        self._render_strings_filtered()

    def _render_strings_filtered(self):
        flt = self.str_filter.get().lower() if hasattr(self, "str_filter") else ""
        lines = []
        shown = 0
        for off, s in self._all_strings:
            if flt and flt not in s.lower():
                continue
            lines.append(f"0x{off:08x}   {s}")
            shown += 1
            if shown >= 8000:
                break
        self._set_text(self.str_text, [("\n".join(lines), None)])
        self.str_count.config(
            text=f"{shown:,} shown / {len(self._all_strings):,} total")

    def _render_strings(self):
        if self.analysis is None:
            return
        if not hasattr(self, "_all_strings"):
            self._all_strings = self.analysis.strings()
        self._render_strings_filtered()

    def _render_imports(self):
        a = self.analysis
        t = self.imp_text
        t.configure(state="normal")
        t.delete("1.0", "end")
        # remove old per-function link tags from a previous file
        for tagname in t.tag_names():
            if tagname.startswith("link::"):
                t.tag_delete(tagname)

        t.insert("end", "🔗  Imported functions\n", "dll")
        t.insert("end", "Underlined names are actually CALLED in the code — "
                        "click one to jump to where it's used.\n", "note")

        if not a.imports:
            t.insert("end", "\n(none found — may be statically linked or "
                            "packed)\n", "fn")
        else:
            by_dll = {}
            for imp in a.imports:
                dll, fn = imp.split("!", 1) if "!" in imp else ("?", imp)
                by_dll.setdefault(dll, []).append(fn)
            for dll in sorted(by_dll):
                t.insert("end", f"\n{dll}\n", "dll")
                for fn in sorted(by_dll[dll]):
                    full = f"{dll}!{fn}"
                    sites = a.xrefs.get(full, [])
                    if sites:
                        tag = f"link::{full}"
                        t.tag_configure(tag, foreground=CALL_C,
                                        underline=True,
                                        font=("Cascadia Mono", 10))
                        t.tag_bind(tag, "<Button-1>",
                                   lambda e, addr=sites[0]: self._jump_to_addr(addr))
                        t.tag_bind(tag, "<Enter>",
                                   lambda e: t.config(cursor="hand2"))
                        t.tag_bind(tag, "<Leave>",
                                   lambda e: t.config(cursor=""))
                        t.insert("end", "    ")
                        t.insert("end", f"{fn:<26}", (tag,))
                        desc = explain_api(fn)
                        extra = f"→ {desc}  " if desc else ""
                        t.insert("end", f" {extra}(used {len(sites)}×, "
                                        "click to jump)\n", "note")
                    else:
                        desc = explain_api(fn)
                        if desc:
                            t.insert("end", f"    {fn:<28}", "fn")
                            t.insert("end", f"→ {desc}\n", "note")
                        else:
                            t.insert("end", f"    {fn}\n", "fn")

        if a.exports:
            t.insert("end", "\n\n📤  Exported functions\n", "dll")
            for e in sorted(a.exports):
                t.insert("end", f"    {e}\n", "fn")
        t.configure(state="disabled")

    def _jump_to_addr(self, addr):
        """Switch to the Code tab and highlight the instruction at addr."""
        iid = getattr(self, "_iid_by_addr", {}).get(addr)
        if not iid:
            self.set_status(f"That call is at 0x{addr:x}, outside the "
                            "disassembled range.")
            return
        self.nb.select(self.tab_code)
        parent = self.code_tree.parent(iid)
        if parent:
            self.code_tree.item(parent, open=True)
        self.code_tree.selection_set(iid)
        self.code_tree.focus(iid)
        self.code_tree.see(iid)
        self._on_code_select()
        self.set_status(f"Jumped to the call at 0x{addr:x}.")

    def _render_hex(self):
        a = self.analysis
        data = a.data[:64 * 1024]      # cap at 64 KB for responsiveness
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hexpart = " ".join(f"{b:02x}" for b in chunk)
            asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:08x}  {hexpart:<47}  {asciipart}")
        note = ""
        if len(a.data) > len(data):
            note = f"\n\n… showing first 64 KB of {len(a.data):,} bytes …"
        self._set_text(self.hex_text, [("\n".join(lines) + note, None)])


def main():
    app = EZREApp()
    app.mainloop()


if __name__ == "__main__":
    main()
