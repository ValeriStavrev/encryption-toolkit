"""My Encryption Tool — educational cryptography desktop app.

Run on Windows:  py -m pip install -r requirements.txt
                 py main.py
"""

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cipher import decrypt_text, encrypt_text, validate_key
from cryptanalysis import Candidate, brute_force_caesar, ranking_note
from file_crypto import decrypt_file, encrypt_file
from integrity import generate_password, sha256_file, sha256_text, validate_checksum, verify_checksum


# Colours are kept together so beginners can customise the theme easily.
BACKGROUND = "#0D1524"
PANEL = "#162033"
TEXT_BACKGROUND = "#10192B"
BORDER = "#293852"
PRIMARY_TEXT = "#F3F6FB"
SECONDARY_TEXT = "#9DAAC0"
ACCENT = "#6F86FF"
ACCENT_HOVER = "#8497FF"
SECONDARY_BUTTON = "#24314A"
SELECTED_TAB = "#425579"  # Slightly lighter; never changes tab dimensions.
SECONDARY_HOVER = "#31405D"
SUCCESS = "#69D3A7"

CHUNK_SIZE = 16_384  # Process and display long text in manageable pieces.
MAX_ATTACK_PREVIEW = 12_000  # Large candidates can still be copied in full.



class EncryptionApp:
    """All of the desktop user interface lives in this class."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("My Encryption Tool — Cryptography Lab")
        self.root.geometry("1060x760")
        self.root.minsize(900, 700)
        self.root.configure(background=BACKGROUND)

        self.key_var = tk.StringVar(value="3")
        self.progress_var = tk.DoubleVar(value=0)
        self.percent_var = tk.StringVar(value="0%")
        self.status_var = tk.StringVar(value="Ready — enter a message to begin.")
        self.file_path_var = tk.StringVar()
        self.file_password_var = tk.StringVar()
        self.file_confirm_var = tk.StringVar()
        self.file_progress_var = tk.DoubleVar(value=0)
        self.file_percent_var = tk.StringVar(value="0%")
        self.file_status_var = tk.StringVar(value="Select a file to begin.")
        self._file_busy = False
        self._attack_busy = False
        self._attack_candidates: list[Candidate] = []
        self.attack_progress_var = tk.DoubleVar(value=0)
        self.attack_percent_var = tk.StringVar(value="0%")
        self.attack_count_var = tk.StringVar(value="0 / 25")
        self.attack_status_var = tk.StringVar(value="Enter Caesar-encrypted text to begin.")
        self.attack_warning_var = tk.StringVar(value="")
        self._attack_ciphertext = ""
        self.attack_hint_var = tk.StringVar(value="Select a result to see the decrypted text.")

        # Level 4: hashing and secure password generation.
        self.text_hash_var = tk.StringVar()
        self.text_hash_status_var = tk.StringVar(value="SHA-256 produces a 64-character hexadecimal digest.")
        self.hash_path_var = tk.StringVar()
        self.hash_expected_var = tk.StringVar()
        self.hash_actual_var = tk.StringVar()
        self.hash_progress_var = tk.DoubleVar(value=0)
        self.hash_percent_var = tk.StringVar(value="0%")
        self.hash_status_var = tk.StringVar(value="Select a file to calculate or check its SHA-256 hash.")
        self._hash_busy = False
        self.password_length_var = tk.StringVar(value="20")
        self.password_lower_var = tk.BooleanVar(value=True)
        self.password_upper_var = tk.BooleanVar(value=True)
        self.password_digit_var = tk.BooleanVar(value=True)
        self.password_symbol_var = tk.BooleanVar(value=True)
        self.generated_password_var = tk.StringVar()
        self.password_status_var = tk.StringVar(value="Generated locally with Python's secrets module.")

        self._messages: queue.Queue[tuple[str, object]] = queue.Queue()
        self._busy = False
        self._output_chunks: list[str] = []
        self._output_index = 0

        self._setup_styles()

        # Use real buttons for navigation rather than Tk's expanding notebook tabs.
        # Both buttons always have the exact same dimensions. Selection changes
        # their colour only, not their padding, border, font or size.
        self.tab_bar = tk.Frame(self.root, bg=BACKGROUND)
        self.tab_bar.pack(fill="x", padx=18, pady=(18, 0))
        self.tab_buttons: list[tk.Button] = []
        for index, label in enumerate((
            "Caesar Cipher", "Secure File Encryption", "Brute-Force Lab", "Hashing & Passwords",
        )):
            self.tab_bar.grid_columnconfigure(index, weight=1, uniform="tabs")
            button = tk.Button(
                self.tab_bar, text=label, height=2,
                font=("Segoe UI", 10, "bold"),
                bg=SECONDARY_BUTTON, fg=SECONDARY_TEXT,
                activebackground=SECONDARY_HOVER, activeforeground=PRIMARY_TEXT,
                relief="flat", borderwidth=0, highlightthickness=0,
                cursor="hand2", command=lambda i=index: self._switch_tab(i),
            )
            button.grid(row=0, column=index, sticky="ew", padx=4)
            self.tab_buttons.append(button)

        # The notebook still manages the pages, but its built-in tab strip is
        # hidden so it cannot grow/shrink the active tab.
        self.tabs = ttk.Notebook(self.root, style="Dark.TNotebook")
        self.tabs.pack(fill="both", expand=True, padx=18, pady=(0, 18))
        self.caesar_tab = tk.Frame(self.tabs, bg=BACKGROUND)
        self.file_tab = tk.Frame(self.tabs, bg=BACKGROUND)
        self.attack_tab = tk.Frame(self.tabs, bg=BACKGROUND)
        self.integrity_tab = tk.Frame(self.tabs, bg=BACKGROUND)
        self.tabs.add(self.caesar_tab, text="Caesar Cipher (Learning)")
        self.tabs.add(self.file_tab, text="Secure File Encryption")
        self.tabs.add(self.attack_tab, text="Brute-Force Lab")
        self.tabs.add(self.integrity_tab, text="Hashing & Passwords")
        self.tabs.bind("<<NotebookTabChanged>>", self._sync_tab_buttons)
        self._create_widgets()
        self._create_file_widgets()
        self._create_attack_widgets()
        self._create_integrity_widgets()
        self._sync_tab_buttons()
        self.root.after(40, self._check_worker_messages)

    def _switch_tab(self, index: int) -> None:
        """Switch pages without changing the size of either tab button."""
        self.tabs.select(index)
        self._sync_tab_buttons()

    def _sync_tab_buttons(self, _event=None) -> None:
        """Make the selected tab lighter while keeping both buttons identical."""
        selected = self.tabs.index(self.tabs.select())
        for index, button in enumerate(self.tab_buttons):
            is_selected = index == selected
            button.configure(
                bg=SELECTED_TAB if is_selected else SECONDARY_BUTTON,
                fg=PRIMARY_TEXT if is_selected else SECONDARY_TEXT,
            )

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Dark.TNotebook", background=BACKGROUND, borderwidth=0)
        style.layout("Dark.TNotebook.Tab", [])  # Hide only the original tab strip.
        style.configure(
            "Attack.Treeview", background=TEXT_BACKGROUND, fieldbackground=TEXT_BACKGROUND,
            foreground=PRIMARY_TEXT, rowheight=29, borderwidth=0,
            font=("Segoe UI", 10),
        )
        style.configure(
            "Attack.Treeview.Heading", background=SECONDARY_BUTTON,
            foreground=PRIMARY_TEXT, font=("Segoe UI", 10, "bold"),
            relief="flat", padding=(8, 8),
        )
        style.map("Attack.Treeview",
                  background=[("selected", SELECTED_TAB)],
                  foreground=[("selected", PRIMARY_TEXT)])
        style.map("Attack.Treeview.Heading",
                  background=[("active", SECONDARY_HOVER)])
        style.configure(
            "Cipher.Horizontal.TProgressbar",
            background=ACCENT,
            troughcolor=SECONDARY_BUTTON,
            bordercolor=SECONDARY_BUTTON,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=13,
        )

    @staticmethod
    def _label(parent: tk.Widget, text: str, *, size: int = 11,
               color: str = PRIMARY_TEXT, bold: bool = False) -> tk.Label:
        return tk.Label(
            parent, text=text, fg=color, bg=parent.cget("bg"),
            font=("Segoe UI", size, "bold" if bold else "normal"),
        )

    @staticmethod
    def _button(parent: tk.Widget, text: str, command, *, prominent=False) -> tk.Button:
        normal_color = ACCENT if prominent else SECONDARY_BUTTON
        hover_color = ACCENT_HOVER if prominent else SECONDARY_HOVER
        return tk.Button(
            parent, text=text, command=command,
            bg=normal_color, fg=PRIMARY_TEXT,
            activebackground=hover_color,
            activeforeground=PRIMARY_TEXT,
            disabledforeground=SECONDARY_TEXT,
            font=("Segoe UI", 10, "bold"),
            relief="flat", bd=0, padx=19, pady=10,
            cursor="hand2", highlightthickness=0,
        )

    def _create_widgets(self) -> None:
        container = tk.Frame(self.caesar_tab, bg=BACKGROUND, padx=32, pady=28)
        container.pack(fill="both", expand=True)

        heading = tk.Frame(container, bg=BACKGROUND)
        heading.pack(fill="x", pady=(0, 20))
        self._label(heading, "My Encryption Tool", size=24, bold=True).pack(anchor="w")
        self._label(
            heading, "A beginner-friendly Caesar cipher demo for learning how basic encryption works.",
            color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(5, 0))

        toolbar = tk.Frame(container, bg=PANEL, padx=18, pady=16,
                           highlightbackground=BORDER, highlightthickness=1)
        toolbar.pack(fill="x", pady=(0, 16))

        key_group = tk.Frame(toolbar, bg=PANEL)
        key_group.pack(side="left", fill="y")
        self._label(key_group, "Shift key (1–25)", bold=True).pack(
            side="left", padx=(0, 12),
        )
        self.key_spinner = tk.Spinbox(
            key_group, from_=1, to=25, textvariable=self.key_var, width=4,
            font=("Segoe UI", 12), justify="center",
            bg=TEXT_BACKGROUND, fg=PRIMARY_TEXT,
            buttonbackground=SECONDARY_BUTTON,
            insertbackground=PRIMARY_TEXT,
            highlightbackground=BORDER, highlightcolor=ACCENT,
            relief="flat", bd=0,
        )
        self.key_spinner.pack(side="left")

        button_group = tk.Frame(toolbar, bg=PANEL)
        button_group.pack(side="right")
        self.encrypt_button = self._button(
            button_group, "Encrypt", lambda: self._start_processing(decrypt=False),
            prominent=True,
        )
        self.encrypt_button.pack(side="left", padx=(0, 9))
        self.decrypt_button = self._button(
            button_group, "Decrypt", lambda: self._start_processing(decrypt=True),
        )
        self.decrypt_button.pack(side="left")

        editors = tk.Frame(container, bg=BACKGROUND)
        editors.pack(fill="both", expand=True)
        editors.grid_columnconfigure(0, weight=1, uniform="textpanels")
        editors.grid_columnconfigure(1, weight=1, uniform="textpanels")
        editors.grid_rowconfigure(0, weight=1)

        self.input_text = self._create_text_panel(
            editors, column=0, title="Your message", description="Type or paste your text here.",
            readonly=False,
        )
        self.output_text = self._create_text_panel(
            editors, column=1, title="Result", description="Your encrypted or decrypted text appears here.",
            readonly=True,
        )

        bottom = tk.Frame(container, bg=PANEL, padx=18, pady=16,
                          highlightbackground=BORDER, highlightthickness=1)
        bottom.pack(fill="x", pady=(16, 0))

        progress_header = tk.Frame(bottom, bg=PANEL)
        progress_header.pack(fill="x")
        self._label(progress_header, "Processing progress", bold=True).pack(side="left")
        tk.Label(
            progress_header, textvariable=self.percent_var, bg=PANEL, fg=SUCCESS,
            font=("Segoe UI", 11, "bold"),
        ).pack(side="right")
        self.progress_bar = ttk.Progressbar(
            bottom, mode="determinate", maximum=100,
            variable=self.progress_var, style="Cipher.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill="x", pady=(10, 14))

        action_bar = tk.Frame(bottom, bg=PANEL)
        action_bar.pack(fill="x")
        self.copy_button = self._button(action_bar, "Copy Result", self._copy_result)
        self.copy_button.pack(side="left", padx=(0, 10))
        self.copy_button.configure(state="disabled")
        self.clear_button = self._button(action_bar, "Clear All", self._clear_all)
        self.clear_button.pack(side="left")

        self.status_label = tk.Label(
            action_bar, textvariable=self.status_var, bg=PANEL, fg=SECONDARY_TEXT,
            anchor="e", justify="right", font=("Segoe UI", 9),
        )
        self.status_label.pack(side="right", fill="x", expand=True, padx=(12, 0))

        self._label(
            container, "Educational note: Caesar cipher is useful for learning, but not for real security.",
            size=9, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(13, 0))

    def _create_file_widgets(self) -> None:
        """Build the second tab; keep file operations independent of Caesar."""
        container = tk.Frame(self.file_tab, bg=BACKGROUND, padx=32, pady=24)
        container.pack(fill="both", expand=True)

        self._label(container, "Password-based file encryption", size=24,
                    bold=True).pack(anchor="w")
        self._label(
            container, "Encrypt files with AES-256-GCM and derive the key from a password using Scrypt.",
            color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(5, 13))

        panel = tk.Frame(container, bg=PANEL, padx=22, pady=18,
                         highlightbackground=BORDER, highlightthickness=1)
        panel.pack(fill="x")

        self._label(panel, "1. Choose a file", bold=True).pack(anchor="w")
        file_row = tk.Frame(panel, bg=PANEL)
        file_row.pack(fill="x", pady=(8, 13))
        self.file_path_entry = self._file_entry(
            file_row, self.file_path_var, readonly=True,
        )
        self.file_path_entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.browse_file_button = self._button(file_row, "Browse...", self._choose_file)
        self.browse_file_button.pack(side="right", padx=(12, 0))

        self._label(panel, "2. Enter a strong password", bold=True).pack(anchor="w", pady=(4, 0))
        self._label(
            panel, "Use a long, unique passphrase. If you forget it, the encrypted file cannot be recovered.",
            size=9, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(4, 7))
        pw_row = tk.Frame(panel, bg=PANEL)
        pw_row.pack(fill="x")
        pw_row.grid_columnconfigure(0, weight=1)
        pw_row.grid_columnconfigure(1, weight=1)
        self.file_password_entry = self._file_entry(
            pw_row, self.file_password_var, show="●",
        )
        self.file_password_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8), ipady=8)
        self.file_confirm_entry = self._file_entry(
            pw_row, self.file_confirm_var, show="●",
        )
        self.file_confirm_entry.grid(row=0, column=1, sticky="ew", padx=(8, 0), ipady=8)
        self._label(pw_row, "Password", size=9, color=SECONDARY_TEXT).grid(
            row=1, column=0, sticky="w", pady=(5, 0),
        )
        self._label(pw_row, "Confirm password (encryption only)", size=9,
                    color=SECONDARY_TEXT).grid(
            row=1, column=1, sticky="w", padx=(8, 0), pady=(5, 0),
        )

        actions = tk.Frame(panel, bg=PANEL)
        actions.pack(fill="x", pady=(18, 2))
        self.file_encrypt_button = self._button(
            actions, "Encrypt File", lambda: self._start_file_operation(decrypt=False),
            prominent=True,
        )
        self.file_encrypt_button.pack(side="left", padx=(0, 12))
        self.file_decrypt_button = self._button(
            actions, "Decrypt File", lambda: self._start_file_operation(decrypt=True),
        )
        self.file_decrypt_button.pack(side="left")

        progress_panel = tk.Frame(container, bg=PANEL, padx=22, pady=18,
                                  highlightbackground=BORDER, highlightthickness=1)
        progress_panel.pack(fill="x", pady=(12, 0))
        title = tk.Frame(progress_panel, bg=PANEL)
        title.pack(fill="x")
        self._label(title, "File processing progress", bold=True).pack(side="left")
        tk.Label(title, textvariable=self.file_percent_var, bg=PANEL, fg=SUCCESS,
                 font=("Segoe UI", 11, "bold")).pack(side="right")
        ttk.Progressbar(
            progress_panel, maximum=100, mode="determinate",
            variable=self.file_progress_var, style="Cipher.Horizontal.TProgressbar",
        ).pack(fill="x", pady=(8, 10))
        tk.Label(
            progress_panel, textvariable=self.file_status_var,
            bg=PANEL, fg=SECONDARY_TEXT, anchor="w", justify="left",
            wraplength=820, font=("Segoe UI", 10),
        ).pack(fill="x")

        self._label(
            container,
            "Output is saved to the location you choose. Existing files are never overwritten.",
            size=9, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(10, 0))
        self._label(
            container, "For learning and personal projects — not independently security-audited.",
            size=9, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(4, 0))

    def _create_attack_widgets(self) -> None:
        """A separate educational tab for breaking the weak Caesar cipher."""
        container = tk.Frame(self.attack_tab, bg=BACKGROUND, padx=30, pady=14)
        container.pack(fill="both", expand=True)

        self._label(container, "Brute-force Caesar cipher", size=23,
                    bold=True).pack(anchor="w")
        self._label(
            container,
            "Try all 25 shifts, then compare English-language patterns in the results.",
            size=10, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(3, 8))

        input_panel = tk.Frame(
            container, bg=PANEL, padx=16, pady=9,
            highlightthickness=1, highlightbackground=BORDER,
        )
        input_panel.pack(fill="x")
        self._label(input_panel, "Encrypted message", bold=True).pack(anchor="w")
        self.attack_input_text = tk.Text(
            input_panel, height=2, wrap="none", bg=TEXT_BACKGROUND,
            fg=PRIMARY_TEXT, insertbackground=PRIMARY_TEXT,
            selectbackground=SELECTED_TAB, relief="flat", bd=0,
            font=("Consolas", 11), padx=11, pady=7, undo=True,
            highlightthickness=0,
        )
        self.attack_input_text.pack(fill="x", pady=(7, 0))
        self.attack_input_text.insert("1.0", "KHOOR ZRUOG")

        controls = tk.Frame(container, bg=BACKGROUND)
        controls.pack(fill="x", pady=(8, 8))
        self.attack_run_button = self._button(
            controls, "Try all 25 keys", self._start_attack, prominent=True,
        )
        self.attack_run_button.pack(side="left", padx=(0, 10))
        self.attack_clear_button = self._button(
            controls, "Clear", self._clear_attack,
        )
        self.attack_clear_button.pack(side="left")
        self._label(
            controls, "Caesar only — not an attack on AES encryption",
            size=9, color=SECONDARY_TEXT,
        ).pack(side="right")

        progress_row = tk.Frame(container, bg=BACKGROUND)
        progress_row.pack(fill="x", pady=(0, 7))
        self._label(progress_row, "Keys tested", size=10, bold=True).pack(side="left")
        tk.Label(
            progress_row, textvariable=self.attack_percent_var, bg=BACKGROUND,
            fg=SUCCESS, font=("Segoe UI", 10, "bold"),
        ).pack(side="right")
        tk.Label(
            progress_row, textvariable=self.attack_count_var, bg=BACKGROUND,
            fg=SECONDARY_TEXT, font=("Segoe UI", 10),
        ).pack(side="right", padx=(0, 16))
        ttk.Progressbar(
            container, maximum=100, mode="determinate",
            variable=self.attack_progress_var, style="Cipher.Horizontal.TProgressbar",
        ).pack(fill="x", pady=(0, 4))
        self._label(
            container,
            "Caesar: 25 shifts  •  AES-256: 2^256 keys (not password strength; AES is not attacked)",
            size=9, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(0, 7))

        # Reserve the two status lines *before* allocating the expanding results
        # workspace. They stay visible even at the 900x700 minimum window size.
        status_area = tk.Frame(container, bg=BACKGROUND)
        status_area.pack(side="bottom", fill="x", pady=(7, 0))
        tk.Label(
            status_area, textvariable=self.attack_status_var, bg=BACKGROUND,
            fg=SECONDARY_TEXT, font=("Segoe UI", 9), wraplength=820,
            anchor="w", justify="left",
        ).pack(fill="x")
        tk.Label(
            status_area, textvariable=self.attack_warning_var, bg=BACKGROUND,
            fg="#E7C58B", font=("Segoe UI", 9), wraplength=820,
            anchor="w", justify="left",
        ).pack(fill="x")

        # A two-column workspace keeps results and the plaintext preview visible.
        workspace = tk.Frame(container, bg=BACKGROUND)
        workspace.pack(fill="both", expand=True)

        results_panel = tk.Frame(
            workspace, bg=PANEL, padx=12, pady=10,
            highlightthickness=1, highlightbackground=BORDER,
        )
        results_panel.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._label(results_panel, "All 25 possible decryptions",
                    bold=True).pack(anchor="w", padx=3, pady=(1, 3))
        tk.Label(
            results_panel,
            text="Score = English-likeness points (not a percentage). Based on letter "
                 "frequency, words, and common 2–3 letter patterns. Higher ranks first.",
            bg=PANEL, fg=SECONDARY_TEXT, font=("Segoe UI", 9),
            anchor="w", justify="left", wraplength=390,
        ).pack(fill="x", padx=3, pady=(0, 8))
        list_holder = tk.Frame(results_panel, bg=TEXT_BACKGROUND)
        list_holder.pack(fill="both", expand=True)
        self.attack_tree = ttk.Treeview(
            list_holder, columns=("rank", "key", "score", "sample"),
            show="headings", selectmode="browse", height=4,
            style="Attack.Treeview",
        )
        for col, label, width, stretch in (
            ("rank", "#", 36, False),
            ("key", "Key", 49, False),
            ("score", "Score", 73, False),
            ("sample", "Decrypted text", 196, True),
        ):
            self.attack_tree.heading(col, text=label, anchor="w")
            self.attack_tree.column(col, width=width, minwidth=width,
                                    stretch=stretch, anchor="w")
        self.attack_tree.pack(side="left", fill="both", expand=True)
        results_scroll = ttk.Scrollbar(
            list_holder, orient="vertical", command=self.attack_tree.yview,
        )
        results_scroll.pack(side="right", fill="y")
        self.attack_tree.configure(yscrollcommand=results_scroll.set)
        self.attack_tree.bind("<<TreeviewSelect>>", self._select_attack_candidate)

        preview_panel = tk.Frame(
            workspace, bg=PANEL, padx=12, pady=10, width=320,
            highlightthickness=1, highlightbackground=BORDER,
        )
        preview_panel.pack(side="right", fill="both")
        preview_panel.pack_propagate(False)
        preview_header = tk.Frame(preview_panel, bg=PANEL)
        preview_header.pack(fill="x", pady=(0, 6))
        self._label(preview_header, "Selected text", bold=True).pack(side="left")
        self.attack_copy_button = self._button(
            preview_header, "Copy plaintext", self._copy_attack_result,
        )
        self.attack_copy_button.pack(side="right")
        self.attack_copy_button.configure(state="disabled")
        tk.Label(
            preview_panel, textvariable=self.attack_hint_var, bg=PANEL,
            fg=SECONDARY_TEXT, font=("Segoe UI", 9), wraplength=276,
            anchor="w", justify="left",
        ).pack(side="bottom", fill="x", pady=(7, 0))
        preview_holder = tk.Frame(preview_panel, bg=TEXT_BACKGROUND)
        preview_holder.pack(fill="both", expand=True)
        self.attack_preview = tk.Text(
            preview_holder, height=7, wrap="word", bg=TEXT_BACKGROUND,
            fg=PRIMARY_TEXT, relief="flat", bd=0,
            font=("Consolas", 10), padx=11, pady=9,
            highlightthickness=0, state="disabled",
        )
        self.attack_preview.pack(side="left", fill="both", expand=True)
        preview_scroll = ttk.Scrollbar(
            preview_holder, orient="vertical", command=self.attack_preview.yview,
        )
        preview_scroll.pack(side="right", fill="y")
        self.attack_preview.configure(yscrollcommand=preview_scroll.set)

    def _set_attack_busy(self, busy: bool) -> None:
        self._attack_busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.attack_input_text, self.attack_run_button,
                       self.attack_clear_button):
            widget.configure(state=state)
        self.attack_copy_button.configure(state="normal" if
                                          not busy and self.attack_tree.selection()
                                          else "disabled")

    def _set_attack_preview(self, value: str) -> None:
        self.attack_preview.configure(state="normal")
        self.attack_preview.delete("1.0", "end")
        self.attack_preview.insert("1.0", value[:MAX_ATTACK_PREVIEW])
        self.attack_preview.configure(state="disabled")

    def _start_attack(self) -> None:
        if self._attack_busy:
            return
        ciphertext = self.attack_input_text.get("1.0", "end-1c")
        if not ciphertext.strip():
            messagebox.showwarning("Empty message", "Enter encrypted text first.")
            return
        if not any(c.isascii() and c.isalpha() for c in ciphertext):
            messagebox.showwarning(
                "No letters", "Enter text containing at least one A-Z letter.",
            )
            return
        self._attack_ciphertext = ciphertext
        self._attack_candidates.clear()
        self.attack_tree.delete(*self.attack_tree.get_children())
        self._set_attack_preview("")
        self.attack_hint_var.set("Analyzing all 25 possible keys…")
        self.attack_progress_var.set(0)
        self.attack_percent_var.set("0%")
        self.attack_count_var.set("0 / 25")
        self.attack_warning_var.set("")
        self.attack_status_var.set("Testing Caesar shifts on a background thread…")
        self._set_attack_busy(True)
        threading.Thread(target=self._attack_worker, args=(ciphertext,),
                         daemon=True).start()

    def _attack_worker(self, ciphertext: str) -> None:
        """Keep longer brute-force attempts off the Tkinter event loop."""
        try:
            candidates = brute_force_caesar(
                ciphertext,
                progress=lambda tried: self._messages.put(("attack_progress", tried)),
            )
            self._messages.put(("attack_complete", candidates))
        except Exception as exc:
            self._messages.put(("attack_error", str(exc)))

    def _show_attack_results(self, candidates: list[Candidate]) -> None:
        self._attack_candidates = candidates
        self.attack_tree.delete(*self.attack_tree.get_children())
        for rank, candidate in enumerate(candidates, 1):
            # A single-line sample keeps the results table compact.
            sample = candidate.plaintext.replace("\r", " ").replace("\n", " ")
            if len(sample) > 105:
                sample = sample[:105] + "…"
            self.attack_tree.insert(
                "", "end", iid=str(candidate.key),
                values=(rank, candidate.key, f"{candidate.score:.1f}", sample),
            )
        self._set_attack_busy(False)
        self.attack_progress_var.set(100)
        self.attack_percent_var.set("100%")
        self.attack_count_var.set("25 / 25")
        best = candidates[0]
        self.attack_status_var.set(
            f"Tested 25 keys. Top English-looking candidate: key {best.key}. "
            "A higher score is not proof or a success probability."
        )
        self.attack_warning_var.set(ranking_note(self._attack_ciphertext))
        self.attack_tree.selection_set(str(best.key))
        self.attack_tree.focus(str(best.key))
        self.attack_tree.see(str(best.key))
        self._select_attack_candidate()

    def _select_attack_candidate(self, _event=None) -> None:
        selected = self.attack_tree.selection()
        if not selected or not self._attack_candidates:
            return
        key = int(selected[0])
        candidate = next((c for c in self._attack_candidates if c.key == key), None)
        if candidate is None:
            return
        self._set_attack_preview(candidate.plaintext)
        if len(candidate.plaintext) > MAX_ATTACK_PREVIEW:
            self.attack_hint_var.set(
                f"Key {key} — showing first {MAX_ATTACK_PREVIEW:,} characters. "
                "Copy selected text copies the full result."
            )
        else:
            self.attack_hint_var.set(
                f"Key {key} — candidate plaintext. A high score is only a clue."
            )
        self.attack_copy_button.configure(state="disabled" if self._attack_busy
                                          else "normal")

    def _copy_attack_result(self) -> None:
        selected = self.attack_tree.selection()
        if self._attack_busy or not selected:
            return
        key = int(selected[0])
        candidate = next((c for c in self._attack_candidates if c.key == key), None)
        if candidate is None:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(candidate.plaintext)
            self.root.update_idletasks()
            self.attack_status_var.set(f"Copied full plaintext for key {key}.")
        except tk.TclError as exc:
            messagebox.showerror("Clipboard error", str(exc))

    def _clear_attack(self) -> None:
        if self._attack_busy:
            return
        self.attack_input_text.delete("1.0", "end")
        self._attack_candidates.clear()
        self.attack_tree.delete(*self.attack_tree.get_children())
        self._set_attack_preview("")
        self.attack_progress_var.set(0)
        self.attack_percent_var.set("0%")
        self.attack_count_var.set("0 / 25")
        self.attack_warning_var.set("")
        self._attack_ciphertext = ""
        self.attack_hint_var.set("Select a result to see the decrypted text.")
        self.attack_status_var.set("Cleared. Enter encrypted text to begin.")
        self.attack_copy_button.configure(state="disabled")
        self.attack_input_text.focus_set()

    def _create_integrity_widgets(self) -> None:
        """Level 4: hashing, file verification, and random passwords."""
        viewport = tk.Frame(self.integrity_tab, bg=BACKGROUND)
        viewport.pack(fill="both", expand=True)
        canvas = tk.Canvas(viewport, bg=BACKGROUND, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(viewport, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.integrity_canvas = canvas
        container = tk.Frame(canvas, bg=BACKGROUND, padx=24, pady=18)
        pane_id = canvas.create_window((0, 0), window=container, anchor="nw")
        container.bind("<Configure>", lambda _evt: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda evt: canvas.itemconfigure(pane_id, width=evt.width))
        # The vertical scrollbar works for both compact and maximized windows.
        # No global mouse-wheel binding is needed: other tabs remain unaffected.
        self._label(container, "Hashing & password tools", size=23, bold=True).pack(anchor="w")
        self._label(
            container, "SHA-256 checksums for integrity • cryptographically secure random passwords.",
            size=10, color=SECONDARY_TEXT,
        ).pack(anchor="w", pady=(4, 14))

        columns = tk.Frame(container, bg=BACKGROUND)
        columns.pack(fill="both", expand=True)
        columns.grid_columnconfigure(0, weight=3, uniform="l4columns")
        columns.grid_columnconfigure(1, weight=2, uniform="l4columns")
        columns.grid_rowconfigure(0, weight=1)
        left = tk.Frame(columns, bg=BACKGROUND)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        right = tk.Frame(columns, bg=BACKGROUND)
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        text_panel = tk.Frame(left, bg=PANEL, padx=14, pady=12,
                              highlightbackground=BORDER, highlightthickness=1)
        text_panel.pack(fill="x", pady=(0, 11))
        self._label(text_panel, "SHA-256 text hash", bold=True).pack(anchor="w")
        self._label(text_panel, "Text is encoded as UTF-8; capitalization and spaces matter.",
                    size=9, color=SECONDARY_TEXT).pack(anchor="w", pady=(2, 6))
        self.hash_text_input = tk.Text(
            text_panel, height=2, wrap="word", font=("Consolas", 11),
            bg=TEXT_BACKGROUND, fg=PRIMARY_TEXT, insertbackground=PRIMARY_TEXT,
            relief="flat", bd=0, padx=9, pady=7, undo=True,
        )
        self.hash_text_input.pack(fill="x")
        self.hash_text_input.insert("1.0", "Hello World")
        text_actions = tk.Frame(text_panel, bg=PANEL)
        text_actions.pack(fill="x", pady=(8, 6))
        self._button(text_actions, "Hash text", self._hash_text, prominent=True).pack(side="left")
        self.text_hash_copy_button = self._button(text_actions, "Copy hash", self._copy_text_hash)
        self.text_hash_copy_button.pack(side="left", padx=(9, 0))
        self.text_hash_copy_button.configure(state="disabled")
        tk.Label(text_panel, textvariable=self.text_hash_var, bg=TEXT_BACKGROUND,
                 fg=PRIMARY_TEXT, font=("Consolas", 9), justify="left",
                 anchor="w", wraplength=380, padx=9, pady=7).pack(fill="x")
        tk.Label(text_panel, textvariable=self.text_hash_status_var, bg=PANEL,
                 fg=SECONDARY_TEXT, font=("Segoe UI", 9), justify="left",
                 anchor="w", wraplength=410).pack(fill="x", pady=(5, 0))

        file_panel = tk.Frame(left, bg=PANEL, padx=14, pady=12,
                              highlightbackground=BORDER, highlightthickness=1)
        file_panel.pack(fill="both", expand=True)
        self._label(file_panel, "File integrity checker", bold=True).pack(anchor="w")
        self._label(file_panel, "Compare a file against a checksum from a trusted source.",
                    size=9, color=SECONDARY_TEXT).pack(anchor="w", pady=(2, 7))
        file_row = tk.Frame(file_panel, bg=PANEL)
        file_row.pack(fill="x")
        self.hash_file_path_entry = self._file_entry(file_row, self.hash_path_var, readonly=True)
        self.hash_file_path_entry.pack(side="left", fill="x", expand=True, ipady=5)
        self.hash_browse_button = self._button(file_row, "Browse", self._choose_hash_file)
        self.hash_browse_button.pack(side="right", padx=(8, 0))
        self._label(file_panel, "Expected SHA-256 checksum (for verification)",
                    size=9, color=SECONDARY_TEXT).pack(anchor="w", pady=(10, 4))
        self.hash_expected_entry = self._file_entry(file_panel, self.hash_expected_var)
        self.hash_expected_entry.pack(fill="x", ipady=5)
        hash_buttons = tk.Frame(file_panel, bg=PANEL)
        hash_buttons.pack(fill="x", pady=(10, 9))
        self.hash_file_button = self._button(hash_buttons, "Hash file", lambda: self._start_hash_file(False),
                                             prominent=True)
        self.hash_file_button.pack(side="left")
        self.hash_verify_button = self._button(hash_buttons, "Verify checksum", lambda: self._start_hash_file(True))
        self.hash_verify_button.pack(side="left", padx=(8, 0))
        self.hash_copy_button = self._button(hash_buttons, "Copy hash", self._copy_file_hash)
        self.hash_copy_button.pack(side="left", padx=(8, 0))
        self.hash_copy_button.configure(state="disabled")
        self._label(file_panel, "Calculated SHA-256", size=9, color=SECONDARY_TEXT).pack(anchor="w")
        tk.Label(file_panel, textvariable=self.hash_actual_var, bg=TEXT_BACKGROUND,
                 fg=PRIMARY_TEXT, font=("Consolas", 9), justify="left",
                 anchor="w", wraplength=390, padx=9, pady=7).pack(fill="x", pady=(4, 7))
        progress_header = tk.Frame(file_panel, bg=PANEL)
        progress_header.pack(fill="x")
        self._label(progress_header, "File progress", size=9, color=SECONDARY_TEXT).pack(side="left")
        tk.Label(progress_header, textvariable=self.hash_percent_var, bg=PANEL,
                 fg=SUCCESS, font=("Segoe UI", 9, "bold")).pack(side="right")
        ttk.Progressbar(file_panel, maximum=100, mode="determinate",
                        variable=self.hash_progress_var,
                        style="Cipher.Horizontal.TProgressbar").pack(fill="x", pady=(5, 7))
        self.hash_status_label = tk.Label(file_panel, textvariable=self.hash_status_var,
                                          bg=PANEL, fg=SECONDARY_TEXT, font=("Segoe UI", 9),
                                          justify="left", anchor="w", wraplength=390)
        self.hash_status_label.pack(fill="x")

        pw_panel = tk.Frame(right, bg=PANEL, padx=14, pady=14,
                            highlightbackground=BORDER, highlightthickness=1)
        pw_panel.pack(fill="x", pady=(0, 11))
        self._label(pw_panel, "Secure password generator", bold=True).pack(anchor="w")
        self._label(pw_panel, "Generate passwords locally with Python's secrets module.",
                    size=9, color=SECONDARY_TEXT).pack(anchor="w", pady=(3, 12))
        length_row = tk.Frame(pw_panel, bg=PANEL)
        length_row.pack(fill="x")
        self._label(length_row, "Length (8–128)", size=10).pack(side="left")
        self.password_length_spin = tk.Spinbox(
            length_row, from_=8, to=128, textvariable=self.password_length_var,
            width=5, font=("Segoe UI", 11), justify="center",
            bg=TEXT_BACKGROUND, fg=PRIMARY_TEXT,
            buttonbackground=SECONDARY_BUTTON, insertbackground=PRIMARY_TEXT,
            relief="flat", bd=2,
        )
        self.password_length_spin.pack(side="right")
        groups = tk.Frame(pw_panel, bg=PANEL)
        groups.pack(fill="x", pady=(12, 10))
        for i, (label, variable) in enumerate((
            ("Lowercase", self.password_lower_var),
            ("Uppercase", self.password_upper_var),
            ("Digits", self.password_digit_var),
            ("Symbols", self.password_symbol_var),
        )):
            toggle = tk.Checkbutton(
                groups, text=label, variable=variable, font=("Segoe UI", 10),
                fg=PRIMARY_TEXT, bg=PANEL, activeforeground=PRIMARY_TEXT,
                activebackground=PANEL, selectcolor=TEXT_BACKGROUND,
                highlightthickness=0, borderwidth=0,
            )
            toggle.grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 8), pady=(2, 3))
        pw_actions = tk.Frame(pw_panel, bg=PANEL)
        pw_actions.pack(fill="x", pady=(2, 9))
        self._button(pw_actions, "Generate", self._generate_password, prominent=True).pack(side="left")
        self.password_copy_button = self._button(pw_actions, "Copy", self._copy_password)
        self.password_copy_button.pack(side="left", padx=(7, 0))
        self.password_copy_button.configure(state="disabled")
        self._label(pw_panel, "Generated password", size=9, color=SECONDARY_TEXT).pack(anchor="w")
        self.password_display = self._file_entry(pw_panel, self.generated_password_var, readonly=True)
        self.password_display.pack(fill="x", ipady=6, pady=(5, 6))
        tk.Label(pw_panel, textvariable=self.password_status_var, bg=PANEL,
                 fg=SECONDARY_TEXT, font=("Segoe UI", 9), justify="left",
                 anchor="w", wraplength=255).pack(fill="x")
        tk.Label(
            pw_panel, text="Tip: use a password manager. Other apps may access clipboard contents.",
            bg=PANEL, fg=SECONDARY_TEXT, font=("Segoe UI", 9),
            anchor="w", justify="left", wraplength=255,
        ).pack(fill="x", pady=(9, 0))

        info = tk.Frame(right, bg=PANEL, padx=14, pady=14,
                        highlightbackground=BORDER, highlightthickness=1)
        info.pack(fill="x")
        self._label(info, "Hashing is not encryption", bold=True).pack(anchor="w")
        tk.Label(
            info, text="SHA-256 is one-way: it does not decrypt. A one-character change "
                       "usually creates a very different hash. Matching checksums "
                       "help detect file changes only when the expected hash is trusted.",
            bg=PANEL, fg=SECONDARY_TEXT, font=("Segoe UI", 10),
            anchor="w", justify="left", wraplength=255,
        ).pack(fill="x", pady=(8, 0))

    def _hash_text(self) -> None:
        content = self.hash_text_input.get("1.0", "end-1c")
        self.text_hash_var.set(sha256_text(content))
        self.text_hash_copy_button.configure(state="normal")
        self.text_hash_status_var.set("Hash generated. Modify a character and hash again to compare.")

    def _copy_value(self, value: str, status_var: tk.StringVar, success: str) -> None:
        if not value:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.root.update_idletasks()
            status_var.set(success)
        except tk.TclError as exc:
            messagebox.showerror("Clipboard error", f"Could not copy to clipboard: {exc}")

    def _copy_text_hash(self) -> None:
        self._copy_value(self.text_hash_var.get(), self.text_hash_status_var,
                         "SHA-256 text hash copied to clipboard.")

    def _choose_hash_file(self) -> None:
        if self._hash_busy:
            return
        path = filedialog.askopenfilename(title="Choose file to hash or verify")
        if path:
            self.hash_path_var.set(path)
            self.hash_actual_var.set("")
            self.hash_copy_button.configure(state="disabled")
            self.hash_progress_var.set(0)
            self.hash_percent_var.set("0%")
            self.hash_status_label.configure(fg=SECONDARY_TEXT)
            self.hash_status_var.set("Ready to hash or verify selected file.")

    def _set_hash_busy(self, busy: bool) -> None:
        self._hash_busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.hash_browse_button, self.hash_file_button,
                       self.hash_verify_button, self.hash_expected_entry):
            widget.configure(state=state)
        self.hash_copy_button.configure(state="normal" if not busy and
                                        bool(self.hash_actual_var.get()) else "disabled")

    def _start_hash_file(self, verify: bool) -> None:
        if self._hash_busy:
            return
        path = self.hash_path_var.get()
        if not path or not Path(path).is_file():
            messagebox.showwarning("File required", "Select an existing file first.")
            return
        expected = None
        if verify:
            try:
                expected = validate_checksum(self.hash_expected_var.get())
            except ValueError as exc:
                messagebox.showerror("Invalid checksum", str(exc))
                return
        self.hash_actual_var.set("")
        self.hash_progress_var.set(0)
        self.hash_percent_var.set("0%")
        self.hash_status_label.configure(fg=SECONDARY_TEXT)
        self.hash_status_var.set("Checking the file bytes…")
        self._set_hash_busy(True)
        threading.Thread(target=self._hash_file_worker, args=(path, expected),
                         daemon=True).start()

    def _hash_file_worker(self, path: str, expected: str | None) -> None:
        try:
            actual = sha256_file(path, progress=lambda n: self._messages.put(("hash_progress", n)))
            self._messages.put(("hash_complete", (actual, expected)))
        except Exception as exc:
            self._messages.put(("hash_error", str(exc)))

    def _copy_file_hash(self) -> None:
        self._copy_value(self.hash_actual_var.get(), self.hash_status_var,
                         "Calculated file hash copied to clipboard.")

    def _generate_password(self) -> None:
        try:
            length = int(self.password_length_var.get().strip())
            value = generate_password(
                length,
                lowercase=self.password_lower_var.get(),
                uppercase=self.password_upper_var.get(),
                digits=self.password_digit_var.get(),
                symbols=self.password_symbol_var.get(),
            )
        except (ValueError, TypeError) as exc:
            messagebox.showerror("Password generator", str(exc))
            return
        self.generated_password_var.set(value)
        self.password_copy_button.configure(state="normal")
        self.password_status_var.set(f"Generated a {len(value)}-character password. Not saved to disk.")

    def _copy_password(self) -> None:
        self._copy_value(self.generated_password_var.get(), self.password_status_var,
                         "Password copied. Clipboard contents may be visible to other apps.")

    @staticmethod
    def _file_entry(parent: tk.Widget, variable: tk.StringVar,
                    *, readonly: bool = False, show: str = "") -> tk.Entry:
        entry = tk.Entry(
            parent, textvariable=variable, show=show,
            bg=TEXT_BACKGROUND, fg=PRIMARY_TEXT,
            readonlybackground=TEXT_BACKGROUND,
            insertbackground=PRIMARY_TEXT, relief="flat", bd=4,
            font=("Segoe UI", 11),
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT,
        )
        if readonly:
            entry.configure(state="readonly")
        return entry

    def _choose_file(self) -> None:
        if self._file_busy:
            return
        chosen = filedialog.askopenfilename(title="Choose a file to encrypt or decrypt")
        if chosen:
            self.file_path_var.set(chosen)
            self.file_status_var.set("Ready. Choose Encrypt File or Decrypt File.")
            self.file_progress_var.set(0)
            self.file_percent_var.set("0%")

    def _set_file_busy(self, busy: bool) -> None:
        self._file_busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.browse_file_button, self.file_encrypt_button,
                       self.file_decrypt_button, self.file_password_entry,
                       self.file_confirm_entry):
            widget.configure(state=state)

    def _start_file_operation(self, *, decrypt: bool) -> None:
        if self._file_busy:
            return
        filepath = self.file_path_var.get()
        password = self.file_password_var.get()
        if not filepath or not Path(filepath).is_file():
            messagebox.showwarning("Choose a file", "Choose an existing file first.")
            return
        if not password:
            messagebox.showwarning("Password required", "Enter a password first.")
            self.file_password_entry.focus_set()
            return
        if not decrypt and password != self.file_confirm_var.get():
            messagebox.showwarning("Passwords differ", "Both password fields must match.")
            return
        src = Path(filepath)
        if decrypt:
            if src.name.lower().endswith(".enc"):
                original = src.name[:-4]
            else:
                original = src.name
            original_path = Path(original)
            if original_path.suffix:
                base = original_path.stem + ".decrypted" + original_path.suffix
            else:
                base = original + ".decrypted"
            title = "Save decrypted file as"
        else:
            base = src.name + ".enc"
            title = "Save encrypted file as"
        destination = filedialog.asksaveasfilename(
            title=title, initialdir=str(src.parent), initialfile=base,
            defaultextension="",  # Do not unexpectedly change the chosen extension.
        )
        if not destination:
            return
        if Path(destination).resolve() == src.resolve():
            messagebox.showerror("Invalid output", "Choose a different output filename.")
            return
        if Path(destination).exists():
            messagebox.showerror("Output already exists", "Choose a new filename; this app never overwrites files.")
            return

        self.file_password_var.set("")
        self.file_confirm_var.set("")
        self.file_progress_var.set(0)
        self.file_percent_var.set("0%")
        self.file_status_var.set("Deriving encryption key and processing file…")
        self._set_file_busy(True)
        threading.Thread(
            target=self._file_worker,
            args=(filepath, destination, password, decrypt),
            daemon=True,
        ).start()

    def _file_worker(self, src: str, dest: str, password: str, decrypt: bool) -> None:
        """Do all cryptographic and disk work away from Tk's UI thread."""
        try:
            operation = decrypt_file if decrypt else encrypt_file
            operation(src, dest, password,
                      progress=lambda value: self._messages.put(("file_progress", value)))
            self._messages.put(("file_complete", dest))
        except Exception as exc:
            self._messages.put(("file_error", str(exc)))

    def _create_text_panel(self, parent: tk.Widget, *, column: int, title: str,
                           description: str, readonly: bool) -> tk.Text:
        outer = tk.Frame(
            parent, bg=PANEL, padx=14, pady=14,
            highlightbackground=BORDER, highlightthickness=1,
        )
        outer.grid(row=0, column=column, sticky="nsew",
                   padx=(0, 8) if column == 0 else (8, 0))
        self._label(outer, title, bold=True).pack(anchor="w")
        self._label(outer, description, size=9, color=SECONDARY_TEXT).pack(
            anchor="w", pady=(3, 11),
        )

        text_holder = tk.Frame(outer, bg=TEXT_BACKGROUND)
        text_holder.pack(fill="both", expand=True)
        scrollbar = tk.Scrollbar(text_holder, bg=SECONDARY_BUTTON,
                                 troughcolor=TEXT_BACKGROUND, relief="flat")
        scrollbar.pack(side="right", fill="y")
        horizontal_scroll = tk.Scrollbar(
            text_holder, orient="horizontal", bg=SECONDARY_BUTTON,
            troughcolor=TEXT_BACKGROUND, relief="flat",
        )
        horizontal_scroll.pack(side="bottom", fill="x")
        # No automatic wrapping: Tk stays responsive even with very long lines.
        editor = tk.Text(
            text_holder, font=("Cascadia Mono", 11), wrap="none",
            bg=TEXT_BACKGROUND, fg=PRIMARY_TEXT, insertbackground=PRIMARY_TEXT,
            selectbackground=ACCENT, selectforeground=BACKGROUND,
            relief="flat", bd=0, padx=12, pady=12, undo=not readonly,
            yscrollcommand=scrollbar.set, xscrollcommand=horizontal_scroll.set,
            highlightthickness=0,
        )
        editor.pack(fill="both", expand=True)
        scrollbar.configure(command=editor.yview)
        horizontal_scroll.configure(command=editor.xview)
        if readonly:
            editor.configure(state="disabled")
        return editor

    def _set_progress(self, percentage: int) -> None:
        percentage = max(0, min(100, percentage))
        self.progress_var.set(percentage)
        self.percent_var.set(f"{percentage}%")

    def _set_output(self, text: str = "", *, append: bool = False) -> None:
        self.output_text.configure(state="normal")
        if not append:
            self.output_text.delete("1.0", "end")
        if text:
            self.output_text.insert("end", text)
        self.output_text.configure(state="disabled")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.encrypt_button, self.decrypt_button,
                       self.clear_button, self.key_spinner, self.input_text):
            widget.configure(state=state)
        # Only complete results are allowed to be copied.
        self.copy_button.configure(state="normal" if not busy and
                                   self.output_text.compare("end-1c", ">", "1.0")
                                   else "disabled")

    def _start_processing(self, *, decrypt: bool) -> None:
        if self._busy:
            return
        try:
            key = int(self.key_var.get().strip())
            validate_key(key)
        except (ValueError, TypeError):
            messagebox.showerror("Invalid key", "Enter a whole-number key from 1 to 25.")
            self.key_spinner.focus_set()
            return

        message = self.input_text.get("1.0", "end-1c")
        if not message:
            messagebox.showwarning("Empty message", "Enter a message before encrypting or decrypting.")
            self.input_text.focus_set()
            return

        self._set_busy(True)
        self._set_progress(0)
        self._set_output()
        self.status_var.set("Decrypting…" if decrypt else "Encrypting…")
        worker = threading.Thread(
            target=self._process_in_background,
            args=(message, key, decrypt), daemon=True,
        )
        worker.start()

    def _process_in_background(self, message: str, key: int, decrypt: bool) -> None:
        """Only do calculations here; Tkinter widgets belong to the UI thread."""
        try:
            operation = decrypt_text if decrypt else encrypt_text
            pieces: list[str] = []
            last_reported = -1
            total = len(message)
            for start in range(0, total, CHUNK_SIZE):
                part = message[start:start + CHUNK_SIZE]
                pieces.append(operation(part, key))
                percentage = min(100, (start + len(part)) * 100 // total)
                if percentage != last_reported:
                    self._messages.put(("progress", percentage))
                    last_reported = percentage
            self._messages.put(("complete", pieces))
        except Exception as exc:
            self._messages.put(("error", str(exc)))

    def _check_worker_messages(self) -> None:
        """Transfer progress from worker thread to the UI safely."""
        try:
            for _ in range(120):  # Do not monopolise the UI event loop.
                kind, data = self._messages.get_nowait()
                if kind == "progress":
                    self._set_progress(int(data))
                elif kind == "complete":
                    self._output_chunks = data  # type: ignore[assignment]
                    self._output_index = 0
                    self.status_var.set("Displaying result…")
                    self.root.after(1, self._display_output_chunks)
                elif kind == "error":
                    self._set_busy(False)
                    self.status_var.set("Unable to process the message.")
                    messagebox.showerror("Processing error", str(data))
                elif kind == "attack_progress":
                    self.attack_progress_var.set(round(int(data) * 100 / 25))
                    self.attack_percent_var.set(f"{round(int(data) * 100 / 25)}%")
                    self.attack_count_var.set(f"{int(data)} / 25")
                    self.attack_status_var.set(f"Tried {data} of 25 keys…")
                elif kind == "attack_complete":
                    self._show_attack_results(data)
                elif kind == "attack_error":
                    self._set_attack_busy(False)
                    self.attack_status_var.set("Could not complete the analysis.")
                    messagebox.showerror("Cryptanalysis error", str(data))
                elif kind == "hash_progress":
                    percentage = max(0, min(100, int(data)))
                    self.hash_progress_var.set(percentage)
                    self.hash_percent_var.set(f"{percentage}%")
                elif kind == "hash_complete":
                    actual, expected = data
                    self.hash_actual_var.set(actual)
                    self.hash_progress_var.set(100)
                    self.hash_percent_var.set("100%")
                    self._set_hash_busy(False)
                    if expected is None:
                        self.hash_status_label.configure(fg=SUCCESS)
                        self.hash_status_var.set("SHA-256 calculated. Copy it or verify against a trusted checksum.")
                    elif verify_checksum(actual, expected):
                        self.hash_status_label.configure(fg=SUCCESS)
                        self.hash_status_var.set("MATCH — the file matches the expected SHA-256 checksum.")
                    else:
                        self.hash_status_label.configure(fg="#E7C58B")
                        self.hash_status_var.set("MISMATCH — file bytes differ from the expected checksum.")
                elif kind == "hash_error":
                    self._set_hash_busy(False)
                    self.hash_status_label.configure(fg="#E7C58B")
                    self.hash_status_var.set("Could not hash the selected file.")
                    messagebox.showerror("File hashing error", str(data))
                elif kind == "file_progress":
                    self.file_progress_var.set(int(data))
                    self.file_percent_var.set(f"{int(data)}%")
                    self.file_status_var.set("Processing file…")
                elif kind == "file_complete":
                    self.file_progress_var.set(100)
                    self.file_percent_var.set("100%")
                    self._set_file_busy(False)
                    self.file_status_var.set(f"Finished! Saved to: {data}")
                    messagebox.showinfo("File saved", f"Success!\n\nSaved to:\n{data}")
                elif kind == "file_error":
                    self._set_file_busy(False)
                    self.file_status_var.set("File operation failed. Your input file is unchanged.")
                    messagebox.showerror("File encryption error", str(data))
        except queue.Empty:
            pass
        self.root.after(40, self._check_worker_messages)

    def _display_output_chunks(self) -> None:
        """Insert a few chunks at a time so a large result does not freeze Tk."""
        try:
            for _ in range(4):
                if self._output_index >= len(self._output_chunks):
                    self._output_chunks = []
                    self._set_progress(100)
                    self._set_busy(False)
                    self.status_var.set("Done! Your result is ready.")
                    return
                self._set_output(self._output_chunks[self._output_index], append=True)
                self._output_index += 1
            self.root.after(1, self._display_output_chunks)
        except tk.TclError as exc:
            self._output_chunks = []
            self._set_busy(False)
            self.status_var.set("Could not display the result.")
            messagebox.showerror("Display error", str(exc))

    def _copy_result(self) -> None:
        if self._busy:
            return
        result = self.output_text.get("1.0", "end-1c")
        if not result:
            self.status_var.set("Nothing to copy yet.")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(result)
            self.root.update_idletasks()
            self.status_var.set("Result copied to clipboard!")
        except tk.TclError as exc:
            messagebox.showerror("Clipboard error", f"Could not copy the result: {exc}")

    def _clear_all(self) -> None:
        if self._busy:
            return
        self.input_text.delete("1.0", "end")
        self._set_output()
        self.key_var.set("3")
        self._set_progress(0)
        self.copy_button.configure(state="disabled")
        self.status_var.set("Cleared. Ready for another message.")
        self.input_text.focus_set()


def main() -> None:
    root = tk.Tk()
    EncryptionApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
