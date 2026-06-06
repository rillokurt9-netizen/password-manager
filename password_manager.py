"""
SecureVault - Password Manager
A complete, production-grade password manager using tkinter and the cryptography library.
All credentials are encrypted with Fernet (AES-128-CBC + HMAC-SHA256).
Master password is verified via PBKDF2HMAC-SHA256 with a unique per-installation salt.
"""

import base64
import json
import os
import secrets
import string
import tkinter as tk
from tkinter import messagebox, ttk
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ─── Application paths ───────────────────────────────────────────────────────

APP_DIR = Path.home() / ".securevault"
CONFIG_FILE = APP_DIR / "config.json"
VAULT_FILE = APP_DIR / "vault.dat"

APP_DIR.mkdir(parents=True, exist_ok=True)

# ─── Crypto helpers ──────────────────────────────────────────────────────────

_KDF_ITERATIONS = 480_000  # OWASP 2023 recommendation for PBKDF2-SHA256


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte Fernet-compatible key from a master password + salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=_KDF_ITERATIONS,
        backend=default_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def _hash_master(password: str, salt: bytes) -> str:
    """Return a hex digest used *only* to verify the master password at login."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=_KDF_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8")).hex()


# ─── Vault (data layer) ───────────────────────────────────────────────────────

class Vault:
    """Handles all persistence: reading, writing, and managing encrypted entries."""

    def __init__(self, fernet: Fernet):
        self._fernet = fernet
        self._entries: list[dict] = []
        self._load()

    # ── private ──────────────────────────────────────────────────────────────

    def _load(self) -> None:
        """Decrypt and load all entries from disk."""
        if not VAULT_FILE.exists():
            self._entries = []
            return
        try:
            raw = VAULT_FILE.read_bytes()
            plaintext = self._fernet.decrypt(raw)
            self._entries = json.loads(plaintext.decode("utf-8"))
        except (InvalidToken, json.JSONDecodeError):
            messagebox.showerror(
                "Vault Error",
                "Could not decrypt the vault. The data may be corrupted.",
            )
            self._entries = []

    def _persist(self) -> None:
        """Encrypt and write all entries to disk atomically."""
        plaintext = json.dumps(self._entries, ensure_ascii=False).encode("utf-8")
        encrypted = self._fernet.encrypt(plaintext)
        # Write to a temp file first, then rename (atomic on all platforms)
        tmp = VAULT_FILE.with_suffix(".tmp")
        tmp.write_bytes(encrypted)
        tmp.replace(VAULT_FILE)

    # ── public ───────────────────────────────────────────────────────────────

    def add(self, service: str, username: str, password: str) -> None:
        self._entries.append(
            {"service": service, "username": username, "password": password}
        )
        self._persist()

    def delete(self, index: int) -> None:
        if 0 <= index < len(self._entries):
            del self._entries[index]
            self._persist()

    def get_display_rows(self) -> list[tuple[int, str, str]]:
        """Return (index, service, username) tuples for the Treeview."""
        return [(i, e["service"], e["username"]) for i, e in enumerate(self._entries)]

    def get_password(self, index: int) -> str:
        """Return the plaintext password for a specific entry."""
        return self._entries[index]["password"]

    def get_username(self, index: int) -> str:
        return self._entries[index]["username"]


# ─── Auth manager ─────────────────────────────────────────────────────────────

class AuthManager:
    """Handles master-password creation, verification, and key derivation."""

    def __init__(self):
        self._config: dict = self._load_config()

    def _load_config(self) -> dict:
        if CONFIG_FILE.exists():
            try:
                return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return {}
        return {}

    def _save_config(self) -> None:
        CONFIG_FILE.write_text(
            json.dumps(self._config, indent=2), encoding="utf-8"
        )

    @property
    def has_master_password(self) -> bool:
        return "password_hash" in self._config

    def create_master_password(self, password: str) -> bool:
        """Hash and store the master password. Returns False if one already exists."""
        if self.has_master_password:
            return False
        salt = os.urandom(32)
        pw_hash = _hash_master(password, salt)
        self._config = {
            "salt": base64.b64encode(salt).decode(),
            "password_hash": pw_hash,
        }
        self._save_config()
        return True

    def verify(self, password: str) -> bool:
        """Verify a candidate master password against the stored hash."""
        if not self.has_master_password:
            return False
        salt = base64.b64decode(self._config["salt"])
        candidate_hash = _hash_master(password, salt)
        # Constant-time comparison to prevent timing attacks
        return secrets.compare_digest(candidate_hash, self._config["password_hash"])

    def derive_fernet(self, password: str) -> Fernet:
        """Derive a Fernet instance from the master password."""
        salt = base64.b64decode(self._config["salt"])
        key = _derive_key(password, salt)
        fernet = Fernet(key)
        # Zero out the key material from local scope immediately
        key = b"\x00" * len(key)
        return fernet


# ─── Password Generator ───────────────────────────────────────────────────────

class PasswordGenerator:
    """Cryptographically secure password generator using the `secrets` module."""

    UPPER = string.ascii_uppercase
    LOWER = string.ascii_lowercase
    DIGITS = string.digits
    SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    @staticmethod
    def generate(
        length: int = 16,
        use_upper: bool = True,
        use_lower: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
    ) -> str:
        alphabet = ""
        required: list[str] = []

        if use_upper:
            alphabet += PasswordGenerator.UPPER
            required.append(secrets.choice(PasswordGenerator.UPPER))
        if use_lower:
            alphabet += PasswordGenerator.LOWER
            required.append(secrets.choice(PasswordGenerator.LOWER))
        if use_digits:
            alphabet += PasswordGenerator.DIGITS
            required.append(secrets.choice(PasswordGenerator.DIGITS))
        if use_symbols:
            alphabet += PasswordGenerator.SYMBOLS
            required.append(secrets.choice(PasswordGenerator.SYMBOLS))

        if not alphabet:
            raise ValueError("At least one character class must be selected.")

        remaining = length - len(required)
        if remaining < 0:
            remaining = 0

        password_chars = required + [secrets.choice(alphabet) for _ in range(remaining)]
        secrets.SystemRandom().shuffle(password_chars)
        return "".join(password_chars)


# ─── UI: reusable widgets ─────────────────────────────────────────────────────

DARK_BG = "#0f1117"
PANEL_BG = "#1a1d27"
CARD_BG = "#21253a"
ACCENT = "#7c6af7"
ACCENT_HOVER = "#9c8fff"
DANGER = "#e05c6a"
DANGER_HOVER = "#f07080"
TEXT_PRIMARY = "#e8eaf0"
TEXT_SECONDARY = "#8a8fa8"
ENTRY_BG = "#2a2f45"
BORDER = "#30354d"
SUCCESS = "#4ec9a0"

FONT_H1 = ("Segoe UI", 20, "bold")
FONT_H2 = ("Segoe UI", 13, "bold")
FONT_BODY = ("Segoe UI", 10)
FONT_MONO = ("Consolas", 10)
FONT_SMALL = ("Segoe UI", 9)


def _styled_button(
    parent,
    text: str,
    command,
    bg: str = ACCENT,
    hover_bg: str = ACCENT_HOVER,
    fg: str = "#ffffff",
    width: int = 14,
) -> tk.Button:
    btn = tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        relief="flat",
        bd=0,
        font=FONT_BODY,
        width=width,
        cursor="hand2",
        activebackground=hover_bg,
        activeforeground=fg,
        padx=8,
        pady=6,
    )
    btn.bind("<Enter>", lambda _: btn.config(bg=hover_bg))
    btn.bind("<Leave>", lambda _: btn.config(bg=bg))
    return btn


def _styled_entry(parent, show: str = "", width: int = 32) -> tk.Entry:
    return tk.Entry(
        parent,
        bg=ENTRY_BG,
        fg=TEXT_PRIMARY,
        insertbackground=TEXT_PRIMARY,
        relief="flat",
        bd=0,
        font=FONT_BODY,
        width=width,
        show=show,
        highlightthickness=1,
        highlightcolor=ACCENT,
        highlightbackground=BORDER,
    )


def _styled_label(parent, text: str, font=FONT_BODY, fg: str = TEXT_PRIMARY, **kw) -> tk.Label:
    return tk.Label(parent, text=text, bg=PANEL_BG, fg=fg, font=font, **kw)


# ─── UI: Setup / Login Window ─────────────────────────────────────────────────

class AuthWindow(tk.Toplevel):
    """
    Shown on launch. Either prompts the user to create a master password
    (first run) or to enter it for subsequent runs.
    """

    def __init__(self, parent: tk.Tk, auth: AuthManager):
        super().__init__(parent)
        self._auth = auth
        self._fernet: Optional[Fernet] = None

        self.title("SecureVault")
        self.resizable(False, False)
        self.configure(bg=DARK_BG)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.grab_set()
        self.focus_force()

        # Center on screen
        self.update_idletasks()
        x = (self.winfo_screenwidth() - self.winfo_width()) // 2
        y = (self.winfo_screenheight() - self.winfo_height()) // 2
        self.geometry(f"+{x}+{y}")

    def _build_ui(self) -> None:
        outer = tk.Frame(self, bg=DARK_BG, padx=40, pady=40)
        outer.pack(fill="both", expand=True)

        # Logo / header
        tk.Label(outer, text="🔒", bg=DARK_BG, font=("Segoe UI", 42)).pack()
        tk.Label(
            outer,
            text="SecureVault",
            bg=DARK_BG,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 22, "bold"),
        ).pack(pady=(4, 2))
        tk.Label(
            outer,
            text=(
                "Create your Master Password"
                if not self._auth.has_master_password
                else "Enter your Master Password"
            ),
            bg=DARK_BG,
            fg=TEXT_SECONDARY,
            font=FONT_BODY,
        ).pack(pady=(0, 20))

        form = tk.Frame(outer, bg=DARK_BG)
        form.pack()

        if not self._auth.has_master_password:
            self._build_setup_form(form)
        else:
            self._build_login_form(form)

    def _row(self, parent, label: str, show: str = "") -> tk.Entry:
        tk.Label(
            parent, text=label, bg=DARK_BG, fg=TEXT_SECONDARY, font=FONT_SMALL, anchor="w"
        ).pack(fill="x", pady=(6, 2))
        e = _styled_entry(parent, show=show, width=28)
        e.configure(bg=ENTRY_BG)  # override parent bg reference
        e.pack(fill="x", ipady=6)
        return e

    def _build_setup_form(self, parent) -> None:
        self._pw_entry = self._row(parent, "New Master Password", show="●")
        self._confirm_entry = self._row(parent, "Confirm Master Password", show="●")

        self._pw_entry.bind("<Return>", lambda _: self._confirm_entry.focus())
        self._confirm_entry.bind("<Return>", lambda _: self._on_create())

        tk.Label(
            parent,
            text="⚠  This password cannot be recovered. Store it safely.",
            bg=DARK_BG,
            fg="#f5a623",
            font=FONT_SMALL,
            wraplength=320,
            justify="left",
        ).pack(pady=(10, 14), fill="x")

        btn = tk.Button(
            parent,
            text="Create Vault",
            command=self._on_create,
            bg=ACCENT,
            fg="#fff",
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            cursor="hand2",
            padx=12,
            pady=8,
        )
        btn.pack(fill="x")
        btn.bind("<Enter>", lambda _: btn.config(bg=ACCENT_HOVER))
        btn.bind("<Leave>", lambda _: btn.config(bg=ACCENT))

    def _build_login_form(self, parent) -> None:
        self._pw_entry = self._row(parent, "Master Password", show="●")
        self._pw_entry.bind("<Return>", lambda _: self._on_login())
        self._pw_entry.focus()

        self._attempts = 0

        btn = tk.Button(
            parent,
            text="Unlock Vault",
            command=self._on_login,
            bg=ACCENT,
            fg="#fff",
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            cursor="hand2",
            padx=12,
            pady=8,
        )
        btn.pack(fill="x", pady=(20, 0))
        btn.bind("<Enter>", lambda _: btn.config(bg=ACCENT_HOVER))
        btn.bind("<Leave>", lambda _: btn.config(bg=ACCENT))

    def _on_create(self) -> None:
        pw = self._pw_entry.get()
        confirm = self._confirm_entry.get()

        if len(pw) < 8:
            messagebox.showwarning(
                "Weak Password", "Master password must be at least 8 characters.", parent=self
            )
            return
        if pw != confirm:
            messagebox.showwarning("Mismatch", "Passwords do not match.", parent=self)
            return

        self._auth.create_master_password(pw)
        self._fernet = self._auth.derive_fernet(pw)
        # Erase local password reference
        pw = confirm = ""
        self._pw_entry.delete(0, "end")
        self._confirm_entry.delete(0, "end")
        self.destroy()

    def _on_login(self) -> None:
        pw = self._pw_entry.get()
        if not self._auth.verify(pw):
            self._attempts += 1
            self._pw_entry.delete(0, "end")
            messagebox.showwarning(
                "Access Denied",
                f"Incorrect master password. (Attempt {self._attempts})",
                parent=self,
            )
            return

        self._fernet = self._auth.derive_fernet(pw)
        pw = ""
        self._pw_entry.delete(0, "end")
        self.destroy()

    def _on_close(self) -> None:
        self.master.destroy()

    @property
    def fernet(self) -> Optional[Fernet]:
        return self._fernet


# ─── UI: Add Credentials Dialog ──────────────────────────────────────────────

class AddCredentialDialog(tk.Toplevel):
    """Modal dialog for adding a new credential entry."""

    def __init__(self, parent, vault: Vault):
        super().__init__(parent)
        self._vault = vault
        self._saved = False

        self.title("Add Credential")
        self.resizable(False, False)
        self.configure(bg=PANEL_BG)
        self.grab_set()
        self.focus_force()

        self._build_ui()
        self.update_idletasks()
        x = (self.winfo_screenwidth() - self.winfo_width()) // 2
        y = (self.winfo_screenheight() - self.winfo_height()) // 2
        self.geometry(f"+{x}+{y}")

    def _build_ui(self) -> None:
        pad = {"padx": 28, "pady": 8}

        tk.Label(
            self,
            text="Add New Credential",
            bg=PANEL_BG,
            fg=TEXT_PRIMARY,
            font=FONT_H2,
        ).pack(padx=28, pady=(20, 4), anchor="w")

        sep = tk.Frame(self, bg=BORDER, height=1)
        sep.pack(fill="x", padx=28, pady=(0, 10))

        # Service
        tk.Label(self, text="Service / Website", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL).pack(anchor="w", **pad)
        self._svc_entry = _styled_entry(self, width=34)
        self._svc_entry.pack(padx=28, ipady=5, fill="x")

        # Username
        tk.Label(self, text="Username / Email", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL).pack(anchor="w", padx=28, pady=(10, 8))
        self._user_entry = _styled_entry(self, width=34)
        self._user_entry.pack(padx=28, ipady=5, fill="x")

        # Password row
        tk.Label(self, text="Password", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL).pack(anchor="w", padx=28, pady=(10, 8))
        pw_row = tk.Frame(self, bg=PANEL_BG)
        pw_row.pack(fill="x", padx=28)

        self._pw_entry = _styled_entry(pw_row, show="●", width=24)
        self._pw_entry.pack(side="left", ipady=5, fill="x", expand=True)

        self._show_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            pw_row,
            text="Show",
            variable=self._show_var,
            command=self._toggle_show,
            bg=PANEL_BG,
            fg=TEXT_SECONDARY,
            activebackground=PANEL_BG,
            selectcolor=ENTRY_BG,
            font=FONT_SMALL,
        ).pack(side="left", padx=(8, 0))

        # Generator options
        gen_frame = tk.LabelFrame(
            self,
            text="  Password Generator  ",
            bg=PANEL_BG,
            fg=TEXT_SECONDARY,
            font=FONT_SMALL,
            bd=1,
            relief="solid",
            highlightbackground=BORDER,
        )
        gen_frame.pack(fill="x", padx=28, pady=(14, 4))

        opt_row = tk.Frame(gen_frame, bg=PANEL_BG)
        opt_row.pack(fill="x", padx=10, pady=6)

        # Length spinner
        tk.Label(opt_row, text="Length:", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL).pack(side="left")
        self._len_var = tk.IntVar(value=16)
        tk.Spinbox(
            opt_row,
            from_=8,
            to=64,
            textvariable=self._len_var,
            width=4,
            bg=ENTRY_BG,
            fg=TEXT_PRIMARY,
            buttonbackground=BORDER,
            relief="flat",
            font=FONT_SMALL,
        ).pack(side="left", padx=(4, 14))

        self._upper_var = tk.BooleanVar(value=True)
        self._lower_var = tk.BooleanVar(value=True)
        self._digit_var = tk.BooleanVar(value=True)
        self._sym_var = tk.BooleanVar(value=True)

        for label, var in [
            ("A-Z", self._upper_var),
            ("a-z", self._lower_var),
            ("0-9", self._digit_var),
            ("!@#", self._sym_var),
        ]:
            tk.Checkbutton(
                opt_row,
                text=label,
                variable=var,
                bg=PANEL_BG,
                fg=TEXT_SECONDARY,
                activebackground=PANEL_BG,
                selectcolor=ENTRY_BG,
                font=FONT_SMALL,
            ).pack(side="left", padx=4)

        gen_btn = _styled_button(gen_frame, "⚡ Generate", self._generate, width=13)
        gen_btn.pack(padx=10, pady=(0, 8))

        # Action buttons
        btn_row = tk.Frame(self, bg=PANEL_BG)
        btn_row.pack(fill="x", padx=28, pady=(16, 20))

        cancel_btn = _styled_button(
            btn_row, "Cancel", self.destroy, bg=CARD_BG, hover_bg=BORDER, width=10
        )
        cancel_btn.pack(side="right", padx=(8, 0))

        save_btn = _styled_button(btn_row, "Save", self._on_save, width=10)
        save_btn.pack(side="right")

        self._svc_entry.focus()

    def _toggle_show(self) -> None:
        self._pw_entry.config(show="" if self._show_var.get() else "●")

    def _generate(self) -> None:
        try:
            pw = PasswordGenerator.generate(
                length=self._len_var.get(),
                use_upper=self._upper_var.get(),
                use_lower=self._lower_var.get(),
                use_digits=self._digit_var.get(),
                use_symbols=self._sym_var.get(),
            )
        except ValueError as exc:
            messagebox.showwarning("Generator", str(exc), parent=self)
            return
        self._pw_entry.delete(0, "end")
        self._pw_entry.insert(0, pw)
        # Show so user can see the generated value
        self._show_var.set(True)
        self._pw_entry.config(show="")

    def _on_save(self) -> None:
        service = self._svc_entry.get().strip()
        username = self._user_entry.get().strip()
        password = self._pw_entry.get()

        if not service:
            messagebox.showwarning("Missing Field", "Service name is required.", parent=self)
            return
        if not username:
            messagebox.showwarning("Missing Field", "Username is required.", parent=self)
            return
        if not password:
            messagebox.showwarning("Missing Field", "Password is required.", parent=self)
            return

        self._vault.add(service, username, password)
        # Erase from entry widgets
        self._pw_entry.delete(0, "end")
        self._saved = True
        self.destroy()

    @property
    def saved(self) -> bool:
        return self._saved


# ─── UI: Main Application Window ──────────────────────────────────────────────

class MainWindow:
    """Primary vault interface shown after successful authentication."""

    def __init__(self, root: tk.Tk, vault: Vault):
        self._root = root
        self._vault = vault

        root.title("SecureVault — Password Manager")
        root.configure(bg=DARK_BG)
        root.minsize(780, 520)

        # Center on screen
        root.update_idletasks()
        w, h = 900, 600
        x = (root.winfo_screenwidth() - w) // 2
        y = (root.winfo_screenheight() - h) // 2
        root.geometry(f"{w}x{h}+{x}+{y}")

        self._build_ui()
        self._refresh_tree()

    def _build_ui(self) -> None:
        # ── Sidebar ──────────────────────────────────────────────────────────
        sidebar = tk.Frame(self._root, bg=PANEL_BG, width=200)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="🔒", bg=PANEL_BG, font=("Segoe UI", 32)).pack(pady=(28, 4))
        tk.Label(
            sidebar,
            text="SecureVault",
            bg=PANEL_BG,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 13, "bold"),
        ).pack()
        tk.Label(
            sidebar, text="Password Manager", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL
        ).pack(pady=(2, 24))

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=4)

        # Nav labels
        for icon, label in [("🗝", "All Passwords"), ("📋", "Clipboard"), ("🔐", "Generator")]:
            row = tk.Frame(sidebar, bg=PANEL_BG, cursor="hand2")
            row.pack(fill="x", padx=12, pady=2)
            tk.Label(row, text=icon, bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_BODY).pack(
                side="left", padx=(8, 6), pady=6
            )
            tk.Label(row, text=label, bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_BODY).pack(
                side="left"
            )

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=16)

        add_btn = tk.Button(
            sidebar,
            text="＋  Add Credential",
            command=self._open_add_dialog,
            bg=ACCENT,
            fg="#fff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            padx=10,
            pady=8,
        )
        add_btn.pack(fill="x", padx=16)
        add_btn.bind("<Enter>", lambda _: add_btn.config(bg=ACCENT_HOVER))
        add_btn.bind("<Leave>", lambda _: add_btn.config(bg=ACCENT))

        # ── Main content ──────────────────────────────────────────────────────
        content = tk.Frame(self._root, bg=DARK_BG)
        content.pack(side="left", fill="both", expand=True)

        # Header bar
        header = tk.Frame(content, bg=PANEL_BG, height=56)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="Your Vault",
            bg=PANEL_BG,
            fg=TEXT_PRIMARY,
            font=FONT_H2,
        ).pack(side="left", padx=20, pady=14)

        self._count_label = tk.Label(
            header, text="", bg=PANEL_BG, fg=TEXT_SECONDARY, font=FONT_SMALL
        )
        self._count_label.pack(side="left", pady=14)

        # Search bar
        search_frame = tk.Frame(header, bg=ENTRY_BG, padx=8, pady=4)
        search_frame.pack(side="right", padx=20, pady=10)
        tk.Label(search_frame, text="🔍", bg=ENTRY_BG, fg=TEXT_SECONDARY).pack(side="left")
        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._refresh_tree())
        tk.Entry(
            search_frame,
            textvariable=self._search_var,
            bg=ENTRY_BG,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=FONT_BODY,
            width=18,
        ).pack(side="left", padx=4)

        # Treeview area
        tree_frame = tk.Frame(content, bg=DARK_BG, padx=20, pady=16)
        tree_frame.pack(fill="both", expand=True)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Vault.Treeview",
            background=CARD_BG,
            foreground=TEXT_PRIMARY,
            fieldbackground=CARD_BG,
            borderwidth=0,
            rowheight=38,
            font=FONT_BODY,
        )
        style.configure(
            "Vault.Treeview.Heading",
            background=PANEL_BG,
            foreground=TEXT_SECONDARY,
            relief="flat",
            font=FONT_SMALL,
        )
        style.map("Vault.Treeview", background=[("selected", ACCENT)])

        columns = ("service", "username", "password")
        self._tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            style="Vault.Treeview",
            selectmode="browse",
        )

        self._tree.heading("service", text="SERVICE / WEBSITE")
        self._tree.heading("username", text="USERNAME / EMAIL")
        self._tree.heading("password", text="PASSWORD")
        self._tree.column("service", width=240, minwidth=120)
        self._tree.column("username", width=240, minwidth=120)
        self._tree.column("password", width=160, minwidth=80)

        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scrollbar.set)

        self._tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Action bar
        action_bar = tk.Frame(content, bg=PANEL_BG, height=54)
        action_bar.pack(fill="x", side="bottom")
        action_bar.pack_propagate(False)

        for text, cmd, bg, hbg in [
            ("📋  Copy Username", self._copy_username, CARD_BG, BORDER),
            ("🔑  Copy Password", self._copy_password, CARD_BG, BORDER),
            ("🗑  Delete Entry", self._delete_entry, DANGER, DANGER_HOVER),
        ]:
            btn = tk.Button(
                action_bar,
                text=text,
                command=cmd,
                bg=bg,
                fg=TEXT_PRIMARY if bg != DANGER else "#fff",
                relief="flat",
                font=FONT_BODY,
                cursor="hand2",
                padx=14,
                pady=8,
            )
            btn.pack(side="left", padx=(12, 0), pady=9)
            _bg, _hbg = bg, hbg
            btn.bind("<Enter>", lambda e, b=btn, h=_hbg: b.config(bg=h))
            btn.bind("<Leave>", lambda e, b=btn, d=_bg: b.config(bg=d))

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _refresh_tree(self) -> None:
        """Repopulate the Treeview, applying any search filter."""
        self._tree.delete(*self._tree.get_children())
        query = self._search_var.get().strip().lower()
        rows = self._vault.get_display_rows()
        shown = 0
        for idx, service, username in rows:
            if query and query not in service.lower() and query not in username.lower():
                continue
            self._tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(service, username, "••••••••••••"),
            )
            shown += 1
        self._count_label.config(text=f"  {shown} item{'s' if shown != 1 else ''}")

    def _selected_index(self) -> Optional[int]:
        sel = self._tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Please select an entry first.")
            return None
        return int(sel[0])

    def _copy_username(self) -> None:
        idx = self._selected_index()
        if idx is None:
            return
        username = self._vault.get_username(idx)
        self._root.clipboard_clear()
        self._root.clipboard_append(username)
        self._root.update()
        self._flash_status("Username copied to clipboard!")

    def _copy_password(self) -> None:
        idx = self._selected_index()
        if idx is None:
            return
        password = self._vault.get_password(idx)
        self._root.clipboard_clear()
        self._root.clipboard_append(password)
        self._root.update()
        # Erase local reference immediately
        password = ""
        self._flash_status("Password copied to clipboard! Clear it after use.")

    def _delete_entry(self) -> None:
        idx = self._selected_index()
        if idx is None:
            return
        iid = self._tree.selection()[0]
        service = self._tree.item(iid)["values"][0]
        if not messagebox.askyesno(
            "Confirm Delete",
            f'Permanently delete the entry for "{service}"?',
        ):
            return
        self._vault.delete(idx)
        self._refresh_tree()

    def _open_add_dialog(self) -> None:
        dialog = AddCredentialDialog(self._root, self._vault)
        self._root.wait_window(dialog)
        if dialog.saved:
            self._refresh_tree()

    def _flash_status(self, message: str) -> None:
        """Show a temporary toast-style banner."""
        toast = tk.Toplevel(self._root)
        toast.overrideredirect(True)
        toast.configure(bg=SUCCESS)

        tk.Label(
            toast,
            text=f"  ✓  {message}  ",
            bg=SUCCESS,
            fg="#0d1117",
            font=("Segoe UI", 10, "bold"),
            padx=12,
            pady=8,
        ).pack()

        # Position at bottom center of main window
        self._root.update_idletasks()
        rx = self._root.winfo_x() + self._root.winfo_width() // 2
        ry = self._root.winfo_y() + self._root.winfo_height() - 80
        toast.geometry(f"+{rx - 180}+{ry}")
        self._root.after(2200, toast.destroy)


# ─── Application entry-point ──────────────────────────────────────────────────

def main() -> None:
    root = tk.Tk()
    root.withdraw()  # Hide until auth completes

    auth = AuthManager()
    auth_win = AuthWindow(root, auth)
    root.wait_window(auth_win)

    fernet = auth_win.fernet
    if fernet is None:
        # User closed the auth window without authenticating
        root.destroy()
        return

    vault = Vault(fernet)
    root.deiconify()
    MainWindow(root, vault)
    root.mainloop()


if __name__ == "__main__":
    main()
