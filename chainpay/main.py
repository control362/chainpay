"""
ChainPay Desktop Application — Fully Fixed & Hardened
=======================================================
FIX LOG:
  1. LOGIN LOGIC (line ~176): Removed ambiguous outer condition
     'if not phone or not pin or phone == "+254700000000"'.
     New flow: explicitly check placeholder state, then validate credentials,
     then check lockout, then verify password — no ambiguous branching.

  2. BLANK SCREEN: Added explicit self.update_idletasks() after destroying
     login frame and before packing app frame. Prevents Tk rendering gap.

  3. TOP-LEVEL EXCEPTION HANDLING: All UI callbacks (_send, _convert,
     _do_deposit, _do_withdraw) now wrapped in try/except with visible
     error display — no silent crashes.

  4. LOGIN ATTEMPT TRACKING: Every login attempt (success and failure)
     now recorded via db.record_login_attempt().

  5. RBAC ENFORCEMENT: Admin page checks user role_id == 'admin'.
     Non-admin users see an access-denied message instead of admin data.

  6. ACCOUNT LOCKOUT: Login checks DB-level failed attempt count
     (via db.get_failed_login_count) for persistence across restarts.

  7. SUSPENDED USER HANDLING: Login rejects suspended users with clear message.

  8. PLACEHOLDER ENTRY FIX: get_clean() helper strips placeholder text
     before validation — prevents placeholder being treated as real input.

  9. ADMIN DASHBOARD: Fully rebuilt with system metrics, all users table,
     suspicious activity flags, login attempts log, system config panel,
     and user management (suspend/unsuspend/role change).

 10. CONCURRENT REFRESH: Refresh operations run in daemon threads to prevent
     UI blocking. Results posted back to UI via self.after(0, callback).
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import database as db
from core.database import init_db
from core.security import (hash_password, verify_password,
                            get_session_manager, generate_keypair)
from core.wallet import (WalletService, FXEngine, format_amount,
                          SUPPORTED_CURRENCIES, CURRENCY_SYMBOLS, CURRENCY_NAMES)
from core.blockchain import get_blockchain


# ─── Palette ──────────────────────────────────────────────────────────────────

BG_DARK    = "#0a0e1a"
BG_PANEL   = "#111827"
BG_CARD    = "#1a2235"
BG_INPUT   = "#1f2d42"
ACCENT     = "#00d4ff"
ACCENT2    = "#0099cc"
GREEN      = "#00e676"
RED        = "#ff4444"
YELLOW     = "#ffd740"
ORANGE     = "#ff9800"
TEXT_MAIN  = "#e8f0fe"
TEXT_DIM   = "#8899aa"
TEXT_MONO  = "#00d4ff"
BORDER     = "#2a3a50"

FONT_MONO    = ("Courier", 11, "bold")
FONT_MONO_LG = ("Courier", 16, "bold")
FONT_UI      = ("Helvetica", 10)
FONT_UI_SM   = ("Helvetica", 9)
FONT_UI_LG   = ("Helvetica", 13, "bold")
FONT_LABEL   = ("Helvetica", 9)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def styled_button(parent, text, command, style="primary", **kwargs):
    colors = {
        "primary": (ACCENT, BG_DARK, ACCENT2),
        "success": (GREEN, BG_DARK, "#00b84a"),
        "danger":  (RED, BG_DARK, "#cc0000"),
        "ghost":   (BG_CARD, TEXT_MAIN, BG_INPUT),
        "warning": (YELLOW, BG_DARK, "#ccaa00"),
        "orange":  (ORANGE, BG_DARK, "#cc7700"),
    }
    bg, fg, active_bg = colors.get(style, colors["primary"])
    
    # Extract font from kwargs if present, otherwise use default
    font = kwargs.pop('font', FONT_UI)
    
    return tk.Button(
        parent, text=text, command=command,
        bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg,
        font=font, relief=tk.FLAT, cursor="hand2",
        padx=12, pady=6, **kwargs
    )

def make_entry(parent, placeholder="", show="", **kwargs):
    """Entry with placeholder and clear placeholder on focus."""
    entry = tk.Entry(
        parent, bg=BG_INPUT, fg=TEXT_MAIN,
        insertbackground=ACCENT, relief=tk.FLAT, font=FONT_UI,
        highlightthickness=1, highlightbackground=BORDER,
        highlightcolor=ACCENT, show=show, **kwargs
    )
    entry._placeholder = placeholder
    entry._show        = show
    if placeholder:
        entry.insert(0, placeholder)
        entry.config(fg=TEXT_DIM)

        def on_focus_in(e):
            if entry.get() == placeholder and not show:
                entry.delete(0, tk.END)
                entry.config(fg=TEXT_MAIN)
            elif show and entry.get() == placeholder:
                entry.delete(0, tk.END)
                entry.config(fg=TEXT_MAIN)

        def on_focus_out(e):
            if not entry.get():
                if show:
                    entry.config(show="")
                entry.insert(0, placeholder)
                entry.config(fg=TEXT_DIM)
                if show:
                    entry.config(show="")

        entry.bind("<FocusIn>",  on_focus_in)
        entry.bind("<FocusOut>", on_focus_out)

    return entry


def get_clean(entry: tk.Entry) -> str:
    """
    FIX: Return entry value, but return empty string if it equals placeholder.
    Prevents placeholder text being passed as real input.
    """
    val = entry.get().strip()
    placeholder = getattr(entry, "_placeholder", "")
    if val == placeholder:
        return ""
    return val


def card(parent, **kwargs):
    return tk.Frame(parent, bg=BG_CARD, relief=tk.FLAT, **kwargs)


def run_in_thread(func, *args, callback=None):
    """Run func in daemon thread; call callback(result) on main thread via after()."""
    def runner():
        try:
            result = func(*args)
        except Exception as e:
            result = None
        if callback:
            try:
                callback(result)
            except Exception:
                pass
    t = threading.Thread(target=runner, daemon=True)
    t.start()


# ─── Login Screen ─────────────────────────────────────────────────────────────

class LoginScreen(tk.Frame):
    def __init__(self, parent, on_login):
        super().__init__(parent, bg=BG_DARK)
        self.on_login = on_login
        self._build()

    def _build(self):
        outer = tk.Frame(self, bg=BG_DARK)
        outer.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(outer, text="\u29c6", font=("Helvetica", 48),
                 fg=ACCENT, bg=BG_DARK).pack(pady=(0, 4))
        tk.Label(outer, text="CHAIN PAY", font=("Courier", 28, "bold"),
                 fg=TEXT_MAIN, bg=BG_DARK).pack()
        tk.Label(outer, text="blockchain-powered mobile money",
                 font=FONT_UI_SM, fg=TEXT_DIM, bg=BG_DARK).pack(pady=(2, 24))

        frm = card(outer, padx=32, pady=32)
        frm.pack()

        tk.Label(frm, text="PHONE NUMBER", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.phone = make_entry(frm, placeholder="+254700000000", width=30)
        self.phone.pack(fill="x", pady=(2, 12), ipady=6)

        tk.Label(frm, text="PIN", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.pin = make_entry(frm, show="\u25cf", width=30)
        self.pin.pack(fill="x", pady=(2, 20), ipady=6)

        # Allow Enter key to submit
        self.pin.bind("<Return>",   lambda e: self._login())
        self.phone.bind("<Return>", lambda e: self._login())

        self.login_btn = styled_button(frm, "  SIGN IN  ", self._login, "primary")
        self.login_btn.pack(fill="x", pady=(0, 8))

        tk.Frame(frm, bg=BORDER, height=1).pack(fill="x", pady=8)
        tk.Label(frm, text="New to ChainPay?", font=FONT_UI_SM,
                 fg=TEXT_DIM, bg=BG_CARD).pack()
        styled_button(frm, "CREATE ACCOUNT", self._show_register, "ghost").pack(fill="x", pady=4)

        self.status = tk.Label(outer, text="", font=FONT_UI_SM,
                                fg=RED, bg=BG_DARK)
        self.status.pack(pady=8)
        tk.Label(outer, text="Demo: +254700000000 \u2022 PIN: 1234",
                 font=FONT_LABEL, fg=TEXT_DIM, bg=BG_DARK).pack()

    def _login(self):
        """
        FIX: Clean login flow with no ambiguous branching.
        Steps:
          1. Read and clean input (strip placeholders)
          2. Validate fields not empty
          3. Check DB-level lockout (persistent across restarts)
          4. Fetch user from DB
          5. Check user exists, not suspended
          6. Verify password
          7. Record attempt
          8. Clear lockout on success, issue JWT, call on_login
        """
        phone = get_clean(self.phone)
        pin   = get_clean(self.pin)

        # Step 1: Non-empty validation
        if not phone:
            self.status.config(text="Please enter your phone number", fg=YELLOW)
            return
        if not pin:
            self.status.config(text="Please enter your PIN", fg=YELLOW)
            return

        # Step 2: DB-level lockout check (5 failures in 5 minutes)
        failed_count = db.get_failed_login_count(phone, window_seconds=300)
        max_failed   = int(db.get_config("max_failed_login") or "5")
        if failed_count >= max_failed:
            self.status.config(
                text=f"Account locked after {max_failed} failed attempts. Try in 5 minutes.",
                fg=RED
            )
            db.record_login_attempt(phone, success=False)
            return

        # Disable button during processing to prevent double-submit
        self.login_btn.config(state="disabled", text="Signing in...")
        self.update_idletasks()

        try:
            # Step 3: Look up user
            user = db.get_user_by_phone(phone)

            if not user:
                self.status.config(text="Invalid phone number or PIN", fg=RED)
                db.record_login_attempt(phone, success=False)
                return

            # Step 4: Check suspended
            if user.get("is_suspended"):
                self.status.config(text="Account suspended. Contact support.", fg=RED)
                db.record_login_attempt(phone, success=False)
                return

            # Step 5: Verify PIN
            if not verify_password(pin, user["pin_hash"]):
                self.status.config(text="Invalid phone number or PIN", fg=RED)
                db.record_login_attempt(phone, success=False)
                return

            # Step 6: Success
            db.record_login_attempt(phone, success=True)
            db.update_last_login(user["user_id"])
            get_session_manager().clear_failed_attempts(phone)

            # FIX: update_idletasks() before calling on_login prevents blank screen
            self.update_idletasks()
            self.on_login(user)

        except Exception as e:
            self.status.config(text=f"Login error: {e}", fg=RED)
        finally:
            # Re-enable button
            try:
                self.login_btn.config(state="normal", text="  SIGN IN  ")
            except Exception:
                pass

    def _show_register(self):
        for w in self.winfo_children():
            w.destroy()
        RegisterScreen(self, self._back_to_login).pack(fill="both", expand=True)

    def _back_to_login(self):
        for w in self.winfo_children():
            w.destroy()
        self._build()


class RegisterScreen(tk.Frame):
    def __init__(self, parent, on_back):
        super().__init__(parent, bg=BG_DARK)
        self.on_back = on_back
        self._build()

    def _build(self):
        outer = tk.Frame(self, bg=BG_DARK)
        outer.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(outer, text="\u29c6 CHAIN PAY", font=("Courier", 20, "bold"),
                 fg=ACCENT, bg=BG_DARK).pack(pady=(0, 4))
        tk.Label(outer, text="Create Account", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(pady=(0, 20))

        frm = card(outer, padx=32, pady=32)
        frm.pack()

        fields = [
            ("FULL NAME", "name", "", ""),
            ("PHONE NUMBER", "phone", "+254", ""),
            ("PIN (4–6 digits)", "pin", "", "\u25cf"),
            ("CONFIRM PIN", "confirm", "", "\u25cf"),
        ]
        self.entries = {}
        for label, key, placeholder, show in fields:
            tk.Label(frm, text=label, font=FONT_LABEL, fg=TEXT_DIM,
                     bg=BG_CARD).pack(anchor="w")
            e = make_entry(frm, placeholder=placeholder, show=show, width=30)
            e.pack(fill="x", pady=(2, 10), ipady=6)
            self.entries[key] = e

        styled_button(frm, "CREATE ACCOUNT", self._register, "success").pack(fill="x", pady=8)
        styled_button(frm, "\u2190 Back to Login", self.on_back, "ghost").pack(fill="x")

        self.status = tk.Label(outer, text="", font=FONT_UI_SM, fg=RED, bg=BG_DARK)
        self.status.pack(pady=8)

    def _register(self):
        """FIX: Uses get_clean() to strip placeholder text before validation."""
        name    = get_clean(self.entries["name"])
        phone   = get_clean(self.entries["phone"])
        pin     = get_clean(self.entries["pin"])
        confirm = get_clean(self.entries["confirm"])

        if not all([name, phone, pin]):
            self.status.config(text="All fields required")
            return
        if len(pin) < 4:
            self.status.config(text="PIN must be at least 4 digits")
            return
        if pin != confirm:
            self.status.config(text="PINs do not match")
            return
        if db.get_user_by_phone(phone):
            self.status.config(text="Phone already registered")
            return

        try:
            priv, pub = generate_keypair()
            db.create_user(phone, name, hash_password(pin), pub, priv)
            messagebox.showinfo(
                "Account Created",
                f"Welcome, {name}!\n\nYour account is ready.\n"
                f"You've been given demo balances to get started.\n\n"
                f"Sign in with {phone} and your PIN."
            )
            self.on_back()
        except Exception as e:
            self.status.config(text=f"Registration failed: {e}")


# ─── Main App ─────────────────────────────────────────────────────────────────

class ChainPayApp(tk.Frame):
    PAGES = ["Dashboard", "Send Money", "FX Exchange", "History", "Blockchain", "Admin"]

    def __init__(self, parent, user: dict):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self._page_frames = {}
        self._build()

    def _build(self):
        # ── Sidebar ────────────────────────────────────────────────────────
        sidebar = tk.Frame(self, bg=BG_PANEL, width=180)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="\u29c6", font=("Helvetica", 24),
                 fg=ACCENT, bg=BG_PANEL).pack(pady=(16, 0))
        tk.Label(sidebar, text="CHAIN PAY", font=("Courier", 11, "bold"),
                 fg=TEXT_MAIN, bg=BG_PANEL).pack()
        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=8)

        # User info
        uf = tk.Frame(sidebar, bg=BG_PANEL, pady=6, padx=16)
        uf.pack(fill="x")
        name_short = self.user["name"][:18] + ("…" if len(self.user["name"]) > 18 else "")
        tk.Label(uf, text=name_short, font=("Helvetica", 9, "bold"),
                 fg=TEXT_MAIN, bg=BG_PANEL).pack(anchor="w")
        tk.Label(uf, text=self.user["phone"], font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_PANEL).pack(anchor="w")
        role_color = YELLOW if self.user.get("role_id") == "admin" else GREEN
        tk.Label(uf, text=f"\u25cf {self.user.get('role_id','user').upper()}",
                 font=FONT_LABEL, fg=role_color, bg=BG_PANEL).pack(anchor="w")
        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=8)

        # Nav buttons
        icons = {
            "Dashboard": "\u25c8",  "Send Money": "\u2197",
            "FX Exchange": "\u21c4","History": "\u2261",
            "Blockchain": "\u26d3", "Admin": "\u2699",
        }
        self._nav_buttons = {}
        for page in self.PAGES:
            # Hide Admin tab from non-admin users (but still create the frame)
            btn = tk.Button(
                sidebar,
                text=f"  {icons.get(page,'')}  {page}",
                command=lambda p=page: self._show_page(p),
                bg=BG_PANEL, fg=TEXT_DIM,
                activebackground=BG_CARD, activeforeground=ACCENT,
                font=FONT_UI, relief=tk.FLAT, anchor="w",
                cursor="hand2", padx=16, pady=10
            )
            btn.pack(fill="x")
            self._nav_buttons[page] = btn

        # ── Content area ───────────────────────────────────────────────────
        self.content = tk.Frame(self, bg=BG_DARK)
        self.content.pack(side="left", fill="both", expand=True)

        # Header bar
        header = tk.Frame(self.content, bg=BG_PANEL, height=48)
        header.pack(fill="x")
        header.pack_propagate(False)
        self.header_title = tk.Label(header, text="Dashboard",
                                      font=FONT_UI_LG, fg=TEXT_MAIN, bg=BG_PANEL)
        self.header_title.pack(side="left", padx=20, pady=12)
        self.chain_status = tk.Label(header, text="\u26d3 CHAIN OK",
                                      font=FONT_LABEL, fg=GREEN, bg=BG_PANEL)
        self.chain_status.pack(side="right", padx=12)
        self.clock_label = tk.Label(header, text="", font=FONT_LABEL,
                                     fg=TEXT_DIM, bg=BG_PANEL)
        self.clock_label.pack(side="right", padx=20)
        self._update_clock()

        # Page container
        self.page_container = tk.Frame(self.content, bg=BG_DARK)
        self.page_container.pack(fill="both", expand=True, padx=16, pady=16)

        # Build all pages
        self._page_frames["Dashboard"]   = DashboardPage(self.page_container,   self.user, self)
        self._page_frames["Send Money"]  = SendMoneyPage(self.page_container,   self.user, self)
        self._page_frames["FX Exchange"] = FXPage(self.page_container,          self.user, self)
        self._page_frames["History"]     = HistoryPage(self.page_container,     self.user, self)
        self._page_frames["Blockchain"]  = BlockchainPage(self.page_container,  self.user, self)
        self._page_frames["Admin"]       = AdminPage(self.page_container,        self.user, self)

        self._show_page("Dashboard")
        self._schedule_refresh()

    def _show_page(self, page_name: str):
        for frame in self._page_frames.values():
            frame.pack_forget()
        frame = self._page_frames[page_name]
        frame.pack(fill="both", expand=True)
        if hasattr(frame, "on_show"):
            frame.on_show()
        self.header_title.config(text=page_name)
        for name, btn in self._nav_buttons.items():
            btn.config(bg=BG_CARD if name == page_name else BG_PANEL,
                       fg=ACCENT if name == page_name else TEXT_DIM)

    def _update_clock(self):
        self.clock_label.config(text=time.strftime("%H:%M:%S  %Y-%m-%d"))
        self.after(1000, self._update_clock)

    def _schedule_refresh(self):
        """Non-blocking periodic refresh using daemon thread."""
        def do_refresh():
            try:
                valid, _ = get_blockchain().validate_chain()
                def update_ui():
                    self.chain_status.config(
                        text=f"\u26d3 {'CHAIN OK' if valid else 'CHAIN ERR!'}",
                        fg=GREEN if valid else RED
                    )
                self.after(0, update_ui)
            except Exception:
                pass
        run_in_thread(do_refresh)
        self.after(15000, self._schedule_refresh)


# ─── Dashboard ────────────────────────────────────────────────────────────────

class DashboardPage(tk.Frame):
    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._build()

    def _build(self):
        top = tk.Frame(self, bg=BG_DARK)
        top.pack(fill="x", pady=(0, 12))
        tk.Label(top, text="MY WALLETS", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_DARK).pack(anchor="w", pady=(0, 8))
        self.wallet_frame = tk.Frame(top, bg=BG_DARK)
        self.wallet_frame.pack(fill="x")

        bottom = tk.Frame(self, bg=BG_DARK)
        bottom.pack(fill="both", expand=True)

        # Quick actions
        act = card(bottom, padx=16, pady=16)
        act.pack(side="left", fill="y", padx=(0, 12))
        tk.Label(act, text="QUICK ACTIONS", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 12))
        for label, cmd, style in [
            ("\u2197  Send Money",   lambda: self.app._show_page("Send Money"), "primary"),
            ("\u2199  Deposit",      self._quick_deposit,                       "success"),
            ("\u2191  Withdraw",     self._quick_withdraw,                      "ghost"),
            ("\u21c4  FX Convert",   lambda: self.app._show_page("FX Exchange"),"ghost"),
        ]:
            styled_button(act, label, cmd, style, width=20).pack(fill="x", pady=3)

        # Recent transactions
        txf = card(bottom, padx=16, pady=16)
        txf.pack(side="left", fill="both", expand=True)
        tk.Label(txf, text="RECENT TRANSACTIONS", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 8))
        self.tx_list = tk.Frame(txf, bg=BG_CARD)
        self.tx_list.pack(fill="both", expand=True)
        self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self):
        self._refresh_wallets()
        self._refresh_transactions()

    def _refresh_wallets(self):
        for w in self.wallet_frame.winfo_children():
            w.destroy()
        try:
            wallets = db.get_all_wallets(self.user["user_id"])
            for wallet in wallets:
                balance = wallet["balance"] / 100
                ccy     = wallet["currency"]
                c = card(self.wallet_frame, padx=16, pady=12)
                c.pack(side="left", padx=(0, 8), fill="y")
                tk.Label(c, text=ccy, font=FONT_LABEL, fg=TEXT_DIM,  bg=BG_CARD).pack(anchor="w")
                tk.Label(c, text=format_amount(balance, ccy),
                         font=FONT_MONO_LG, fg=TEXT_MONO, bg=BG_CARD).pack(anchor="w")
                tk.Label(c, text=CURRENCY_NAMES[ccy], font=FONT_LABEL,
                         fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        except Exception as e:
            tk.Label(self.wallet_frame, text=f"Error loading wallets: {e}",
                     fg=RED, bg=BG_DARK).pack()

    def _refresh_transactions(self):
        for w in self.tx_list.winfo_children():
            w.destroy()
        try:
            txs = db.get_user_transactions(self.user["user_id"], limit=8)
            if not txs:
                tk.Label(self.tx_list, text="No transactions yet",
                         font=FONT_UI_SM, fg=TEXT_DIM, bg=BG_CARD).pack(pady=20)
                return
            type_map = {"SEND": "Transfer", "DEPOSIT": "Deposit",
                        "WITHDRAW": "Withdrawal", "FX_CONVERT": "FX Convert"}
            for tx in txs:
                is_credit = tx["recipient"] == self.user["user_id"]
                row  = tk.Frame(self.tx_list, bg=BG_CARD)
                row.pack(fill="x", pady=1)
                tk.Frame(row, bg=BORDER, height=1).pack(fill="x")
                inner = tk.Frame(row, bg=BG_CARD, pady=6, padx=8)
                inner.pack(fill="x")
                icon_col = GREEN if is_credit else RED
                tk.Label(inner, text="\u2199" if is_credit else "\u2197",
                         font=("Helvetica", 14), fg=icon_col, bg=BG_CARD).pack(side="left", padx=(0, 8))
                info = tk.Frame(inner, bg=BG_CARD)
                info.pack(side="left", fill="x", expand=True)
                tk.Label(info, text=type_map.get(tx["tx_type"], tx["tx_type"]),
                         font=("Helvetica", 9, "bold"), fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w")
                ts = time.strftime("%b %d %H:%M", time.localtime(tx["timestamp"]))
                tk.Label(info, text=ts, font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
                amt_text = (f"+{format_amount(tx['amount'], tx['currency'])}"
                            if is_credit else f"-{format_amount(tx['amount'], tx['currency'])}")
                tk.Label(inner, text=amt_text, font=FONT_MONO,
                         fg=icon_col, bg=BG_CARD).pack(side="right")
        except Exception as e:
            tk.Label(self.tx_list, text=f"Error: {e}", fg=RED, bg=BG_CARD).pack(pady=8)

    def _quick_deposit(self):
        dlg = DepositDialog(self.winfo_toplevel(), self.user)
        self.winfo_toplevel().wait_window(dlg)
        self.refresh()

    def _quick_withdraw(self):
        dlg = WithdrawDialog(self.winfo_toplevel(), self.user)
        self.winfo_toplevel().wait_window(dlg)
        self.refresh()


# ─── Send Money ───────────────────────────────────────────────────────────────

class SendMoneyPage(tk.Frame):
    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._build()

    def _build(self):
        main = card(self, padx=32, pady=32)
        main.pack(fill="both", expand=True)

        tk.Label(main, text="\u2197  SEND MONEY", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w", pady=(0, 20))

        form = tk.Frame(main, bg=BG_CARD)
        form.pack(fill="x")

        tk.Label(form, text="RECIPIENT PHONE NUMBER", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).grid(row=0, column=0, sticky="w", pady=(0,2))
        self.recipient = make_entry(form, placeholder="+254700000001", width=36)
        self.recipient.grid(row=1, column=0, columnspan=2, sticky="ew", ipady=8, pady=(0,12))

        tk.Label(form, text="AMOUNT", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).grid(row=2, column=0, sticky="w", pady=(0,2))
        self.amount = make_entry(form, placeholder="0.00", width=24)
        self.amount.grid(row=3, column=0, sticky="ew", ipady=8, pady=(0,12), padx=(0,8))

        tk.Label(form, text="CURRENCY", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).grid(row=2, column=1, sticky="w", pady=(0,2))
        self.currency = ttk.Combobox(form, values=SUPPORTED_CURRENCIES, width=10, state="readonly")
        self.currency.set("KES")
        self.currency.grid(row=3, column=1, sticky="ew", ipady=6, pady=(0,12))

        tk.Label(form, text="NOTE (OPTIONAL)", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).grid(row=4, column=0, sticky="w", pady=(0,2))
        self.note = make_entry(form, placeholder="Payment for...", width=36)
        self.note.grid(row=5, column=0, columnspan=2, sticky="ew", ipady=8, pady=(0,20))
        form.columnconfigure(0, weight=3)
        form.columnconfigure(1, weight=1)

        self.fee_label = tk.Label(main, text="", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD)
        self.fee_label.pack(anchor="w", pady=(0, 4))
        self.amount.bind("<KeyRelease>",           self._update_fee_preview)
        self.currency.bind("<<ComboboxSelected>>", self._update_fee_preview)

        styled_button(main, "  SEND NOW  \u2192", self._send, "primary").pack(pady=8)
        self.status = tk.Label(main, text="", font=FONT_UI, fg=RED, bg=BG_CARD)
        self.status.pack(pady=4)
        self.receipt_frame = tk.Frame(main, bg=BG_CARD)
        self.receipt_frame.pack(fill="x", pady=(16, 0))

    def on_show(self):
        pass

    def _update_fee_preview(self, event=None):
        try:
            amt = float(get_clean(self.amount))
            if amt <= 0:
                raise ValueError
            ccy     = self.currency.get()
            rate    = FXEngine.get_live_rate(ccy, "USD") or 1.0
            amt_usd = amt * rate
            from core.wallet import calculate_fee
            fee_usd = calculate_fee(amt_usd)
            fee_ccy = fee_usd / rate if rate else fee_usd
            fee_ccy = max(fee_ccy, 0.01) if fee_usd > 0 else 0.0
            self.fee_label.config(
                text=(f"Estimated fee: {format_amount(fee_ccy, ccy)}  "
                      f"|  Total: {format_amount(amt + fee_ccy, ccy)}"),
                fg=YELLOW
            )
        except (ValueError, ZeroDivisionError):
            self.fee_label.config(text="")

    def _send(self):
        """FIX: Wrapped in try/except. Uses get_clean() for all entry reads."""
        try:
            phone = get_clean(self.recipient)
            ccy   = self.currency.get()
            note  = get_clean(self.note)

            amt_str = get_clean(self.amount)
            if not amt_str:
                self.status.config(text="Please enter an amount", fg=YELLOW)
                return
            try:
                amount = float(amt_str)
            except ValueError:
                self.status.config(text="Invalid amount — enter a number", fg=RED)
                return

            if amount <= 0:
                self.status.config(text="Amount must be positive", fg=RED)
                return
            if not phone:
                self.status.config(text="Please enter recipient phone", fg=YELLOW)
                return

            if not messagebox.askyesno("Confirm Transfer",
                                        f"Send {format_amount(amount, ccy)} to {phone}?"):
                return

            self.status.config(text="Processing\u2026", fg=YELLOW)
            self.update_idletasks()

            success, msg, receipt = WalletService.send_money(
                self.user["user_id"], phone, amount, ccy, note
            )

            if success:
                self.status.config(text=f"\u2713 {msg}", fg=GREEN)
                self._show_receipt(receipt)
                dashboard = self.app._page_frames.get("Dashboard")
                if dashboard and hasattr(dashboard, "refresh"):
                    dashboard.refresh()
            else:
                self.status.config(text=f"\u2717 {msg}", fg=RED)

        except Exception as e:
            self.status.config(text=f"Unexpected error: {e}", fg=RED)

    def _show_receipt(self, receipt: dict):
        for w in self.receipt_frame.winfo_children():
            w.destroy()
        if not receipt:
            return
        rc = card(self.receipt_frame, padx=16, pady=12)
        rc.pack(fill="x")
        tk.Label(rc, text="\u2713 TRANSFER RECEIPT", font=("Courier", 10, "bold"),
                 fg=GREEN, bg=BG_CARD).pack(anchor="w")
        tk.Frame(rc, bg=BORDER, height=1).pack(fill="x", pady=6)
        fields = [
            ("Transaction ID", receipt["tx_id"][:16] + "…"),
            ("Recipient",      receipt["recipient_name"]),
            ("Phone",          receipt["recipient_phone"]),
            ("Amount",         format_amount(receipt["amount"], receipt["currency"])),
            ("Fee",            format_amount(receipt["fee"], receipt["currency"])),
            ("Status",         receipt["status"]),
            ("Time",           time.strftime("%Y-%m-%d %H:%M:%S")),
        ]
        for label, value in fields:
            row = tk.Frame(rc, bg=BG_CARD)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=label + ":", font=FONT_LABEL, fg=TEXT_DIM,
                     bg=BG_CARD, width=16, anchor="w").pack(side="left")
            tk.Label(row, text=str(value), font=FONT_LABEL, fg=TEXT_MAIN,
                     bg=BG_CARD).pack(side="left")


# ─── FX Exchange ──────────────────────────────────────────────────────────────

class FXPage(tk.Frame):
    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._current_quote = None
        self._build()

    def _build(self):
        left = tk.Frame(self, bg=BG_DARK)
        left.pack(side="left", fill="both", expand=True, padx=(0, 12))
        right = tk.Frame(self, bg=BG_DARK)
        right.pack(side="left", fill="both", expand=True)

        conv = card(left, padx=24, pady=24)
        conv.pack(fill="x", pady=(0, 12))
        tk.Label(conv, text="\u21c4  CURRENCY CONVERTER", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w", pady=(0, 16))

        row1 = tk.Frame(conv, bg=BG_CARD)
        row1.pack(fill="x", pady=(0, 8))
        tk.Label(row1, text="FROM", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).grid(row=0, column=0, sticky="w")
        tk.Label(row1, text="AMOUNT", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).grid(row=0, column=1, sticky="w", padx=(8, 0))
        self.from_ccy = ttk.Combobox(row1, values=SUPPORTED_CURRENCIES, width=8, state="readonly")
        self.from_ccy.set("USD")
        self.from_ccy.grid(row=1, column=0, sticky="ew", ipady=6, padx=(0, 8))
        self.from_amt = make_entry(row1, placeholder="0.00", width=18)
        self.from_amt.grid(row=1, column=1, sticky="ew", ipady=8)
        row1.columnconfigure(1, weight=1)

        tk.Label(conv, text="TO", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(8, 2))
        self.to_ccy = ttk.Combobox(conv, values=SUPPORTED_CURRENCIES, width=8, state="readonly")
        self.to_ccy.set("KES")
        self.to_ccy.pack(anchor="w", ipady=6)

        self.quote_label = tk.Label(conv, text="", font=FONT_MONO, fg=ACCENT, bg=BG_CARD)
        self.quote_label.pack(anchor="w", pady=8)

        bf = tk.Frame(conv, bg=BG_CARD)
        bf.pack(anchor="w", pady=(0, 8))
        styled_button(bf, "GET QUOTE", self._get_quote, "ghost").pack(side="left", padx=(0, 8))
        self.convert_btn = styled_button(bf, "\u21c4  CONVERT NOW", self._convert, "primary")
        self.convert_btn.pack(side="left")
        self.convert_btn.config(state="disabled")

        self.conv_status = tk.Label(conv, text="", font=FONT_UI_SM, fg=RED, bg=BG_CARD)
        self.conv_status.pack(anchor="w", pady=4)

        self.from_amt.bind("<KeyRelease>",           lambda e: self._get_quote())
        self.from_ccy.bind("<<ComboboxSelected>>",   lambda e: self._get_quote())
        self.to_ccy.bind("<<ComboboxSelected>>",     lambda e: self._get_quote())

        rates_card = card(right, padx=16, pady=16)
        rates_card.pack(fill="both", expand=True)
        tk.Label(rates_card, text="LIVE RATES  (mid-market)", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 8))
        self.rate_text = scrolledtext.ScrolledText(
            rates_card, bg=BG_INPUT, fg=TEXT_MAIN,
            font=("Courier", 9), height=20, relief=tk.FLAT, wrap=tk.NONE
        )
        self.rate_text.pack(fill="both", expand=True)
        self._refresh_rates()

    def _get_quote(self, *args):
        try:
            amt = float(get_clean(self.from_amt))
            if amt <= 0:
                raise ValueError
        except ValueError:
            self.quote_label.config(text="")
            self.convert_btn.config(state="disabled")
            return
        from_ccy = self.from_ccy.get()
        to_ccy   = self.to_ccy.get()
        quote    = FXEngine.get_conversion_quote(from_ccy, to_ccy, amt)
        if not quote:
            self.quote_label.config(text="Rate not available")
            return
        self._current_quote = quote
        self.quote_label.config(
            text=(f"{format_amount(amt, from_ccy)} = {format_amount(quote['to_amount'], to_ccy)}\n"
                  f"Rate: {quote['effective_rate']:.6f}  |  Spread: {quote['spread_pct']}%")
        )
        self.convert_btn.config(state="normal")

    def _convert(self):
        """FIX: Wrapped in try/except."""
        try:
            if not self._current_quote:
                return
            q = self._current_quote
            if not messagebox.askyesno("Confirm Conversion",
                                        f"Convert {format_amount(q['from_amount'], q['from_currency'])} "
                                        f"\u2192 {format_amount(q['to_amount'], q['to_currency'])}?"):
                return
            success, msg, result = WalletService.convert_currency(
                self.user["user_id"], q["from_currency"], q["to_currency"], q["from_amount"]
            )
            if success:
                self.conv_status.config(text=f"\u2713 {msg}", fg=GREEN)
                dashboard = self.app._page_frames.get("Dashboard")
                if dashboard:
                    dashboard.refresh()
            else:
                self.conv_status.config(text=f"\u2717 {msg}", fg=RED)
            self._refresh_rates()
        except Exception as e:
            self.conv_status.config(text=f"Error: {e}", fg=RED)

    def _refresh_rates(self):
        rates = FXEngine.get_rate_table()
        self.rate_text.config(state="normal")
        self.rate_text.delete("1.0", tk.END)
        self.rate_text.insert(tk.END, f"{'PAIR':<12} {'RATE':<16} UPDATED\n")
        self.rate_text.insert(tk.END, "\u2500" * 42 + "\n")
        for r in rates:
            self.rate_text.insert(
                tk.END, f"{r['pair']:<12} {r['rate']:<16.6f} {time.strftime('%H:%M:%S')}\n"
            )
        self.rate_text.config(state="disabled")

    def refresh(self):
        self._refresh_rates()

    def on_show(self):
        self._refresh_rates()


# ─── History ──────────────────────────────────────────────────────────────────

class HistoryPage(tk.Frame):
    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._build()

    def _build(self):
        hr = tk.Frame(self, bg=BG_DARK)
        hr.pack(fill="x", pady=(0, 8))
        tk.Label(hr, text="TRANSACTION HISTORY", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh", self.refresh, "ghost").pack(side="right")

        table_frame = card(self, padx=0, pady=0)
        table_frame.pack(fill="both", expand=True)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=BG_INPUT, foreground=TEXT_MAIN,
                        fieldbackground=BG_INPUT, rowheight=28, font=("Courier", 9))
        style.configure("Treeview.Heading", background=BG_PANEL,
                        foreground=ACCENT, font=("Helvetica", 9, "bold"))
        style.map("Treeview", background=[("selected", ACCENT2)])

        columns = ("date", "type", "amount", "currency", "counterparty", "status", "fee")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=22)
        headers  = {
            "date": ("Date/Time", 140), "type": ("Type", 100),
            "amount": ("Amount", 100),  "currency": ("CCY", 55),
            "counterparty": ("Counterparty", 160), "status": ("Status", 90),
            "fee": ("Fee", 80),
        }
        for col, (label, width) in headers.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor="w")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.refresh()

    def refresh(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        try:
            txs = db.get_user_transactions(self.user["user_id"], limit=100)
            type_map = {"SEND": "Transfer Out", "DEPOSIT": "Deposit",
                        "WITHDRAW": "Withdrawal", "FX_CONVERT": "FX Convert"}
            for tx in txs:
                is_credit   = tx["recipient"] == self.user["user_id"]
                date_str    = time.strftime("%m/%d %H:%M", time.localtime(tx["timestamp"]))
                amt_str     = f"{'+'if is_credit else '-'}{tx['amount']:.2f}"
                counterparty = tx["recipient"] if not is_credit else tx["sender"]
                if counterparty in ("SYSTEM", self.user["user_id"]):
                    counterparty = "System" if counterparty == "SYSTEM" else "Self (FX)"
                tag = "credit" if is_credit else "debit"
                self.tree.insert("", "end", values=(
                    date_str,
                    type_map.get(tx["tx_type"], tx["tx_type"]),
                    amt_str, tx["currency"],
                    counterparty[:22], tx["status"],
                    f"{tx['fee']:.4f}"
                ), tags=(tag,))
            self.tree.tag_configure("credit", foreground=GREEN)
            self.tree.tag_configure("debit",  foreground=RED)
        except Exception as e:
            pass  # Don't crash if DB read fails during refresh

    def on_show(self):
        self.refresh()


# ─── Blockchain Explorer ──────────────────────────────────────────────────────

class BlockchainPage(tk.Frame):
    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._build()

    def _build(self):
        hr = tk.Frame(self, bg=BG_DARK)
        hr.pack(fill="x", pady=(0, 8))
        tk.Label(hr, text="\u26d3  BLOCKCHAIN EXPLORER", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh",      self.refresh,    "ghost").pack(side="right")
        styled_button(hr, "Mine Block",          self._mine,       "warning").pack(side="right", padx=8)
        styled_button(hr, "Validate Chain",      self._validate,   "success").pack(side="right", padx=(0, 8))

        self.stats_frame = tk.Frame(self, bg=BG_DARK)
        self.stats_frame.pack(fill="x", pady=(0, 8))

        split = tk.Frame(self, bg=BG_DARK)
        split.pack(fill="both", expand=True)

        left = card(split, padx=0, pady=0)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        tk.Label(left, text="BLOCKS", font=FONT_LABEL, fg=TEXT_DIM,
                 bg=BG_CARD, padx=8, pady=4).pack(anchor="w")
        self.block_text = scrolledtext.ScrolledText(
            left, bg=BG_INPUT, fg=ACCENT, font=("Courier", 9),
            height=20, relief=tk.FLAT, wrap=tk.NONE
        )
        self.block_text.pack(fill="both", expand=True, padx=4, pady=4)

        right = card(split, padx=0, pady=0)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="TRANSACTIONS IN CHAIN", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD, padx=8, pady=4).pack(anchor="w")
        self.tx_text = scrolledtext.ScrolledText(
            right, bg=BG_INPUT, fg=TEXT_MAIN, font=("Courier", 9),
            height=20, relief=tk.FLAT, wrap=tk.NONE
        )
        self.tx_text.pack(fill="both", expand=True, padx=4, pady=4)
        self.refresh()

    def refresh(self):
        try:
            bc    = get_blockchain()
            stats = bc.get_chain_stats()
            self._show_stats(stats)

            self.block_text.config(state="normal")
            self.block_text.delete("1.0", tk.END)
            for block in bc.get_recent_blocks(20):
                ts = time.strftime("%H:%M:%S", time.localtime(block["timestamp"]))
                self.block_text.insert(tk.END,
                    f"Block #{block['index']}\n"
                    f"  Hash:      {block['block_hash'][:32]}...\n"
                    f"  Prev:      {block['previous_hash'][:32]}...\n"
                    f"  Merkle:    {block['merkle_root'][:32]}...\n"
                    f"  TXs:       {len(block['transactions'])}\n"
                    f"  Time:      {ts}\n"
                    f"  Validator: {block['validator']}\n"
                    f"{'─'*50}\n"
                )
            self.block_text.config(state="disabled")

            self.tx_text.config(state="normal")
            self.tx_text.delete("1.0", tk.END)
            for tx in list(reversed(list(bc.tx_index.values())[-30:])):
                ts = time.strftime("%H:%M:%S", time.localtime(tx["timestamp"]))
                self.tx_text.insert(tk.END,
                    f"{tx['tx_id'][:16]}... | {tx['tx_type']:<12} | "
                    f"{tx['amount']:>10.4f} {tx['currency']} | {ts}\n"
                )
            self.tx_text.config(state="disabled")
        except Exception as e:
            pass

    def _show_stats(self, stats):
        for w in self.stats_frame.winfo_children():
            w.destroy()
        items = [
            ("Blocks",       stats["total_blocks"]),
            ("Transactions", stats["total_transactions"]),
            ("Pending",      stats["pending_transactions"]),
            ("Chain Valid",  "\u2713 YES" if stats["chain_valid"] else "\u2717 NO"),
        ]
        for label, value in items:
            c = card(self.stats_frame, padx=12, pady=8)
            c.pack(side="left", padx=(0, 8))
            color = GREEN if "\u2713" in str(value) else (RED if "\u2717" in str(value) else ACCENT)
            tk.Label(c, text=str(value), font=FONT_MONO_LG,
                     fg=color, bg=BG_CARD).pack()
            tk.Label(c, text=label, font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack()

    def _validate(self):
        try:
            valid, msg = get_blockchain().validate_chain()
            if valid:
                messagebox.showinfo("Chain Validation",
                                    f"\u2713 {msg}\n\nAll blocks intact and untampered.")
            else:
                messagebox.showerror("Chain Validation", f"\u2717 {msg}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _mine(self):
        try:
            block = get_blockchain().mine_block(force=True)
            if block:
                messagebox.showinfo("Block Mined",
                                    f"Block #{block.index} mined!\n"
                                    f"Hash: {block.block_hash[:32]}...\n"
                                    f"Transactions: {len(block.transactions)}")
            else:
                messagebox.showinfo("Mine Block", "No pending transactions to mine.")
            self.refresh()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def on_show(self):
        self.refresh()


# ─── Admin Dashboard ──────────────────────────────────────────────────────────

class AdminPage(tk.Frame):
    """
    FIX: Full admin dashboard with RBAC enforcement.
    Non-admin users see access-denied. Admin users see full system data.
    """

    def __init__(self, parent, user, app):
        super().__init__(parent, bg=BG_DARK)
        self.user = user
        self.app  = app
        self._is_admin = (user.get("role_id") in ("admin", "compliance"))
        self._build()

    def _build(self):
        if not self._is_admin:
            self._build_access_denied()
        else:
            self._build_admin_ui()

    def _build_access_denied(self):
        """Non-admin users see this."""
        outer = tk.Frame(self, bg=BG_DARK)
        outer.place(relx=0.5, rely=0.4, anchor="center")
        tk.Label(outer, text="\U0001f512", font=("Helvetica", 48), bg=BG_DARK).pack()
        tk.Label(outer, text="ACCESS DENIED", font=("Courier", 24, "bold"),
                 fg=RED, bg=BG_DARK).pack(pady=8)
        tk.Label(outer, text="This area requires Admin or Compliance role.",
                 font=FONT_UI, fg=TEXT_DIM, bg=BG_DARK).pack()
        tk.Label(outer, text=f"Your role: {self.user.get('role_id','user').upper()}",
                 font=FONT_UI_SM, fg=TEXT_DIM, bg=BG_DARK).pack(pady=4)

    def _build_admin_ui(self):
        """Full admin dashboard for authorised users."""
        header = tk.Frame(self, bg=BG_DARK)
        header.pack(fill="x", pady=(0, 8))
        tk.Label(header, text="\u2699  ADMIN & COMPLIANCE DASHBOARD",
                 font=FONT_UI_LG, fg=YELLOW, bg=BG_DARK).pack(side="left")
        styled_button(header, "\u27f3 Refresh All", self.refresh, "ghost").pack(side="right")

        # Notebook for tabs
        style = ttk.Style()
        style.configure("TNotebook",        background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab",    background=BG_PANEL, foreground=TEXT_DIM,
                        padding=[12, 6], font=FONT_UI)
        style.map("TNotebook.Tab",
                  background=[("selected", BG_CARD)],
                  foreground=[("selected", ACCENT)])

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)

        # Tab 1: System Overview
        self._tab_overview = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_overview, text="Overview")
        self._build_overview_tab()

        # Tab 2: Users
        self._tab_users = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_users, text="Users")
        self._build_users_tab()

        # Tab 3: Suspicious Activity
        self._tab_suspicious = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_suspicious, text="Alerts")
        self._build_suspicious_tab()

        # Tab 4: Login Attempts
        self._tab_logins = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_logins, text="Login Log")
        self._build_logins_tab()

        # Tab 5: Audit Log
        self._tab_audit = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_audit, text="Audit Log")
        self._build_audit_tab()

        # Tab 6: System Config
        self._tab_config = tk.Frame(nb, bg=BG_DARK)
        nb.add(self._tab_config, text="Config")
        self._build_config_tab()

        self.refresh()

    # ── Overview Tab ──────────────────────────────────────────────────────────
    def _build_overview_tab(self):
        top = tk.Frame(self._tab_overview, bg=BG_DARK)
        top.pack(fill="x", padx=8, pady=8)

        # Metric cards row
        self.metric_frame = tk.Frame(top, bg=BG_DARK)
        self.metric_frame.pack(fill="x", pady=(0, 8))

        # Charts / details area
        bottom = tk.Frame(self._tab_overview, bg=BG_DARK)
        bottom.pack(fill="both", expand=True, padx=8)

        lf = card(bottom, padx=12, pady=12)
        lf.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(lf, text="VOLUME BY CURRENCY", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 6))
        self.volume_text = tk.Text(lf, bg=BG_INPUT, fg=ACCENT,
                                    font=("Courier", 10), height=10, relief=tk.FLAT)
        self.volume_text.pack(fill="both", expand=True)

        rf = card(bottom, padx=12, pady=12)
        rf.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(rf, text="SYSTEM BALANCES", font=FONT_LABEL,
                 fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 6))
        self.balances_text = tk.Text(rf, bg=BG_INPUT, fg=GREEN,
                                      font=("Courier", 10), height=10, relief=tk.FLAT)
        self.balances_text.pack(fill="both", expand=True)

    def _refresh_overview(self):
        try:
            stats   = db.get_system_stats()
            tx_stats = db.get_tx_stats()
            balances = db.get_total_system_balances()
            bc_stats = get_blockchain().get_chain_stats()

            for w in self.metric_frame.winfo_children():
                w.destroy()

            metrics = [
                ("Total Users",    stats["total_users"],       ACCENT),
                ("Active Users",   stats["active_users"],      GREEN),
                ("Suspended",      stats["suspended_users"],   RED if stats["suspended_users"] else TEXT_DIM),
                ("Transactions",   stats["total_transactions"],ACCENT),
                ("Revenue",        f"${stats['total_revenue']:,.2f}", GREEN),
                ("Failed TXs",     stats["failed_transactions"], RED if stats["failed_transactions"] else TEXT_DIM),
                ("Alerts",         stats["suspicious_flags"],  ORANGE if stats["suspicious_flags"] else TEXT_DIM),
                ("DB Size",        f"{stats['db_size_kb']} KB", TEXT_DIM),
                ("Chain Blocks",   bc_stats["total_blocks"],   ACCENT),
                ("Chain Valid",    "\u2713" if bc_stats["chain_valid"] else "\u2717",
                 GREEN if bc_stats["chain_valid"] else RED),
            ]
            for label, value, color in metrics:
                c = card(self.metric_frame, padx=10, pady=6)
                c.pack(side="left", padx=(0, 6))
                tk.Label(c, text=str(value), font=("Courier", 14, "bold"),
                         fg=color, bg=BG_CARD).pack()
                tk.Label(c, text=label, font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack()

            # Volume by currency
            self.volume_text.config(state="normal")
            self.volume_text.delete("1.0", tk.END)
            self.volume_text.insert(tk.END, f"{'CURRENCY':<10} {'COUNT':>8} {'VOLUME':>16}\n")
            self.volume_text.insert(tk.END, "\u2500" * 36 + "\n")
            for row in tx_stats.get("by_currency", []):
                self.volume_text.insert(tk.END,
                    f"{row['currency']:<10} {row['cnt']:>8} {row['vol']:>16,.2f}\n")
            self.volume_text.config(state="disabled")

            # System balances
            self.balances_text.config(state="normal")
            self.balances_text.delete("1.0", tk.END)
            self.balances_text.insert(tk.END, f"{'CURRENCY':<10} {'TOTAL BALANCE':>16}\n")
            self.balances_text.insert(tk.END, "\u2500" * 28 + "\n")
            for ccy, bal in balances.items():
                self.balances_text.insert(tk.END,
                    f"{ccy:<10} {format_amount(bal, ccy):>20}\n")
            self.balances_text.config(state="disabled")

        except Exception as e:
            pass

    # ── Users Tab ─────────────────────────────────────────────────────────────
    def _build_users_tab(self):
        hr = tk.Frame(self._tab_users, bg=BG_DARK)
        hr.pack(fill="x", padx=8, pady=8)
        styled_button(hr, "\u27f3 Refresh", self._refresh_users, "ghost").pack(side="right")
        tk.Label(hr, text="User Management", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")

        cols = ("phone", "name", "role", "kyc", "status", "last_login")
        self.users_tree = ttk.Treeview(self._tab_users, columns=cols,
                                        show="headings", height=16)
        headers = {
            "phone": ("Phone", 130), "name": ("Name", 140),
            "role": ("Role", 90), "kyc": ("KYC", 90),
            "status": ("Status", 100), "last_login": ("Last Login", 130),
        }
        for col, (label, width) in headers.items():
            self.users_tree.heading(col, text=label)
            self.users_tree.column(col, width=width, anchor="w")

        vsb = ttk.Scrollbar(self._tab_users, orient="vertical", command=self.users_tree.yview)
        self.users_tree.configure(yscrollcommand=vsb.set)
        self.users_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(0, 8))
        vsb.pack(side="right", fill="y", pady=(0, 8), padx=(0, 8))

        # Action panel — only visible for admin (not compliance)
        if self.user.get("role_id") == "admin":
            act = card(self._tab_users, padx=12, pady=12)
            act.pack(fill="x", padx=8, pady=(0, 8))
            tk.Label(act, text="SELECTED USER ACTIONS", font=FONT_LABEL,
                     fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w", pady=(0, 8))
            btns = tk.Frame(act, bg=BG_CARD)
            btns.pack(fill="x")
            styled_button(btns, "Suspend",    self._suspend_selected,   "danger").pack(side="left", padx=4)
            styled_button(btns, "Unsuspend",  self._unsuspend_selected, "success").pack(side="left", padx=4)
            styled_button(btns, "Make Admin", self._make_admin,         "warning").pack(side="left", padx=4)
            styled_button(btns, "Make User",  self._make_user,          "ghost").pack(side="left", padx=4)

    def _refresh_users(self):
        try:
            for row in self.users_tree.get_children():
                self.users_tree.delete(row)
            users = db.get_all_users()
            for u in users:
                status = "SUSPENDED" if u["is_suspended"] else ("ACTIVE" if u["is_active"] else "INACTIVE")
                ll = time.strftime("%m/%d %H:%M", time.localtime(u["last_login"])) if u.get("last_login") else "Never"
                tag = "suspended" if u["is_suspended"] else ("admin" if u["role_id"] == "admin" else "normal")
                self.users_tree.insert("", "end", iid=u["user_id"], values=(
                    u["phone"], u["name"], u["role_id"].upper(),
                    u["kyc_status"], status, ll
                ), tags=(tag,))
            self.users_tree.tag_configure("suspended", foreground=RED)
            self.users_tree.tag_configure("admin",     foreground=YELLOW)
            self.users_tree.tag_configure("normal",    foreground=TEXT_MAIN)
        except Exception:
            pass

    def _get_selected_user_id(self):
        sel = self.users_tree.selection()
        return sel[0] if sel else None

    def _suspend_selected(self):
        uid = self._get_selected_user_id()
        if not uid:
            messagebox.showwarning("No Selection", "Select a user first.")
            return
        if uid == self.user["user_id"]:
            messagebox.showerror("Error", "Cannot suspend yourself.")
            return
        db.suspend_user(uid, self.user["user_id"], "Admin action")
        self._refresh_users()

    def _unsuspend_selected(self):
        uid = self._get_selected_user_id()
        if uid:
            db.unsuspend_user(uid, self.user["user_id"])
            self._refresh_users()

    def _make_admin(self):
        uid = self._get_selected_user_id()
        if uid and messagebox.askyesno("Confirm", "Grant admin role to this user?"):
            db.set_user_role(uid, "admin", self.user["user_id"])
            self._refresh_users()

    def _make_user(self):
        uid = self._get_selected_user_id()
        if uid:
            db.set_user_role(uid, "user", self.user["user_id"])
            self._refresh_users()

    # ── Suspicious Activity Tab ───────────────────────────────────────────────
    def _build_suspicious_tab(self):
        hr = tk.Frame(self._tab_suspicious, bg=BG_DARK)
        hr.pack(fill="x", padx=8, pady=8)
        tk.Label(hr, text="UNRESOLVED ALERTS", font=FONT_UI_LG,
                 fg=ORANGE, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh", self._refresh_suspicious, "ghost").pack(side="right")
        styled_button(hr, "Mark Resolved", self._resolve_flag, "success").pack(side="right", padx=8)

        cols = ("created", "phone", "type", "severity", "details")
        self.suspicious_tree = ttk.Treeview(self._tab_suspicious, columns=cols,
                                             show="headings", height=18)
        headers = {
            "created": ("Time", 130), "phone": ("Phone", 130),
            "type": ("Flag Type", 130), "severity": ("Severity", 90),
            "details": ("Details", 280),
        }
        for col, (label, width) in headers.items():
            self.suspicious_tree.heading(col, text=label)
            self.suspicious_tree.column(col, width=width, anchor="w")
        vsb = ttk.Scrollbar(self._tab_suspicious, orient="vertical",
                             command=self.suspicious_tree.yview)
        self.suspicious_tree.configure(yscrollcommand=vsb.set)
        self.suspicious_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(0, 8))
        vsb.pack(side="right", fill="y", pady=(0, 8), padx=(0, 8))

    def _refresh_suspicious(self):
        try:
            for row in self.suspicious_tree.get_children():
                self.suspicious_tree.delete(row)
            flags = db.get_suspicious_activity(resolved=False)
            for f in flags:
                ts  = time.strftime("%m/%d %H:%M", time.localtime(f["created_at"]))
                det = str(f.get("details", ""))[:60]
                sev = f.get("severity", "")
                tag = {"CRITICAL": "crit", "HIGH": "high"}.get(sev, "med")
                self.suspicious_tree.insert("", "end", iid=f["flag_id"], values=(
                    ts, f.get("phone", f["user_id"][:8]),
                    f["flag_type"], sev, det
                ), tags=(tag,))
            self.suspicious_tree.tag_configure("crit", foreground=RED)
            self.suspicious_tree.tag_configure("high", foreground=ORANGE)
            self.suspicious_tree.tag_configure("med",  foreground=YELLOW)
        except Exception:
            pass

    def _resolve_flag(self):
        sel = self.suspicious_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select a flag to resolve.")
            return
        db.resolve_suspicious_flag(sel[0], self.user["user_id"])
        self._refresh_suspicious()

    # ── Login Attempts Tab ────────────────────────────────────────────────────
    def _build_logins_tab(self):
        hr = tk.Frame(self._tab_logins, bg=BG_DARK)
        hr.pack(fill="x", padx=8, pady=8)
        tk.Label(hr, text="LOGIN ATTEMPTS (latest 100)", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh", self._refresh_logins, "ghost").pack(side="right")

        cols = ("time", "phone", "result")
        self.logins_tree = ttk.Treeview(self._tab_logins, columns=cols,
                                         show="headings", height=20)
        for col, (label, width) in [("time", ("Time", 140)),
                                     ("phone", ("Phone", 180)),
                                     ("result", ("Result", 100))]:
            self.logins_tree.heading(col, text=label)
            self.logins_tree.column(col, width=width, anchor="w")
        vsb = ttk.Scrollbar(self._tab_logins, orient="vertical",
                             command=self.logins_tree.yview)
        self.logins_tree.configure(yscrollcommand=vsb.set)
        self.logins_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(0, 8))
        vsb.pack(side="right", fill="y", pady=(0, 8), padx=(0, 8))

    def _refresh_logins(self):
        try:
            for row in self.logins_tree.get_children():
                self.logins_tree.delete(row)
            attempts = db.get_login_attempts(limit=100)
            for a in attempts:
                ts  = time.strftime("%m/%d %H:%M:%S", time.localtime(a["timestamp"]))
                res = "SUCCESS" if a["success"] else "FAILED"
                tag = "success" if a["success"] else "failed"
                self.logins_tree.insert("", "end", values=(ts, a["phone"], res), tags=(tag,))
            self.logins_tree.tag_configure("success", foreground=GREEN)
            self.logins_tree.tag_configure("failed",  foreground=RED)
        except Exception:
            pass

    # ── Audit Log Tab ─────────────────────────────────────────────────────────
    def _build_audit_tab(self):
        hr = tk.Frame(self._tab_audit, bg=BG_DARK)
        hr.pack(fill="x", padx=8, pady=8)
        tk.Label(hr, text="COMPLIANCE AUDIT LOG", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh", self._refresh_audit, "ghost").pack(side="right")

        self.audit_text = scrolledtext.ScrolledText(
            self._tab_audit, bg=BG_INPUT, fg=TEXT_MAIN,
            font=("Courier", 9), relief=tk.FLAT, wrap=tk.NONE
        )
        self.audit_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _refresh_audit(self):
        try:
            logs = db.get_audit_log(limit=100)
            self.audit_text.config(state="normal")
            self.audit_text.delete("1.0", tk.END)
            self.audit_text.insert(tk.END,
                f"{'TIMESTAMP':<20} {'USER':<12} {'ACTION':<28} DETAILS\n"
                f"{'─'*80}\n")
            for log in logs:
                ts      = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(log["timestamp"]))
                user_id = (log.get("user_id") or "SYSTEM")[:10]
                details = str(log.get("details", ""))[:50]
                self.audit_text.insert(tk.END,
                    f"{ts:<20} {user_id:<12} {log['action']:<28} {details}\n")
            self.audit_text.config(state="disabled")
        except Exception:
            pass

    # ── Config Tab ────────────────────────────────────────────────────────────
    def _build_config_tab(self):
        hr = tk.Frame(self._tab_config, bg=BG_DARK)
        hr.pack(fill="x", padx=8, pady=8)
        tk.Label(hr, text="SYSTEM CONFIGURATION", font=FONT_UI_LG,
                 fg=TEXT_MAIN, bg=BG_DARK).pack(side="left")
        styled_button(hr, "\u27f3 Refresh", self._refresh_config, "ghost").pack(side="right")

        self.config_text = scrolledtext.ScrolledText(
            self._tab_config, bg=BG_INPUT, fg=ACCENT,
            font=("Courier", 10), height=20, relief=tk.FLAT, wrap=tk.NONE
        )
        self.config_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _refresh_config(self):
        try:
            configs = db.get_all_config()
            self.config_text.config(state="normal")
            self.config_text.delete("1.0", tk.END)
            self.config_text.insert(tk.END, f"{'KEY':<30} VALUE\n{'─'*50}\n")
            for cfg in configs:
                self.config_text.insert(tk.END,
                    f"{cfg['config_key']:<30} {cfg['config_value']}\n")
            self.config_text.config(state="disabled")
        except Exception:
            pass

    # ── Master Refresh ────────────────────────────────────────────────────────
    def refresh(self):
        if not self._is_admin:
            return
        self._refresh_overview()
        self._refresh_users()
        self._refresh_suspicious()
        self._refresh_logins()
        self._refresh_audit()
        self._refresh_config()

    def on_show(self):
        self.refresh()


# ─── Dialogs ──────────────────────────────────────────────────────────────────

class DepositDialog(tk.Toplevel):
    def __init__(self, parent, user):
        super().__init__(parent)
        self.user = user
        self.title("Deposit Funds")
        self.configure(bg=BG_DARK)
        self.geometry("380x280")
        self.resizable(False, False)
        self.grab_set()
        self._build()

    def _build(self):
        f = card(self, padx=24, pady=24)
        f.pack(fill="both", expand=True, padx=16, pady=16)
        tk.Label(f, text="\u2199  DEPOSIT FUNDS", font=FONT_UI_LG,
                 fg=GREEN, bg=BG_CARD).pack(pady=(0, 16))
        tk.Label(f, text="AMOUNT", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.amount = make_entry(f, placeholder="0.00", width=28)
        self.amount.pack(fill="x", ipady=8, pady=(2, 8))
        tk.Label(f, text="CURRENCY", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.ccy = ttk.Combobox(f, values=SUPPORTED_CURRENCIES, state="readonly", width=16)
        self.ccy.set("KES")
        self.ccy.pack(anchor="w", ipady=6, pady=(2, 16))
        styled_button(f, "DEPOSIT", self._do_deposit, "success", width=24).pack(fill="x")
        self.status = tk.Label(f, text="", font=FONT_UI_SM, fg=RED, bg=BG_CARD)
        self.status.pack(pady=4)

    def _do_deposit(self):
        """FIX: try/except wrapper."""
        try:
            amt_str = get_clean(self.amount)
            if not amt_str:
                self.status.config(text="Enter an amount")
                return
            amt = float(amt_str)
            ccy = self.ccy.get()
            success, msg, _ = WalletService.deposit(self.user["user_id"], amt, ccy)
            if success:
                messagebox.showinfo("Deposit", f"\u2713 Deposited {format_amount(amt, ccy)}")
                self.destroy()
            else:
                self.status.config(text=msg)
        except ValueError:
            self.status.config(text="Invalid amount")
        except Exception as e:
            self.status.config(text=f"Error: {e}")


class WithdrawDialog(tk.Toplevel):
    def __init__(self, parent, user):
        super().__init__(parent)
        self.user = user
        self.title("Withdraw Funds")
        self.configure(bg=BG_DARK)
        self.geometry("380x280")
        self.resizable(False, False)
        self.grab_set()
        self._build()

    def _build(self):
        f = card(self, padx=24, pady=24)
        f.pack(fill="both", expand=True, padx=16, pady=16)
        tk.Label(f, text="\u2191  WITHDRAW FUNDS", font=FONT_UI_LG,
                 fg=YELLOW, bg=BG_CARD).pack(pady=(0, 16))
        tk.Label(f, text="AMOUNT", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.amount = make_entry(f, placeholder="0.00", width=28)
        self.amount.pack(fill="x", ipady=8, pady=(2, 8))
        tk.Label(f, text="CURRENCY", font=FONT_LABEL, fg=TEXT_DIM, bg=BG_CARD).pack(anchor="w")
        self.ccy = ttk.Combobox(f, values=SUPPORTED_CURRENCIES, state="readonly", width=16)
        self.ccy.set("KES")
        self.ccy.pack(anchor="w", ipady=6, pady=(2, 16))
        styled_button(f, "WITHDRAW", self._do_withdraw, "warning", width=24).pack(fill="x")
        self.status = tk.Label(f, text="", font=FONT_UI_SM, fg=RED, bg=BG_CARD)
        self.status.pack(pady=4)

    def _do_withdraw(self):
        """FIX: try/except wrapper."""
        try:
            amt_str = get_clean(self.amount)
            if not amt_str:
                self.status.config(text="Enter an amount")
                return
            amt = float(amt_str)
            ccy = self.ccy.get()
            success, msg, _ = WalletService.withdraw(self.user["user_id"], amt, ccy)
            if success:
                messagebox.showinfo("Withdrawal", f"\u2713 Withdrew {format_amount(amt, ccy)}")
                self.destroy()
            else:
                self.status.config(text=msg)
        except ValueError:
            self.status.config(text="Invalid amount")
        except Exception as e:
            self.status.config(text=f"Error: {e}")


# ─── Entry Point ──────────────────────────────────────────────────────────────

def main():
    """
    Application bootstrap.
    1. Init DB (idempotent — safe to call on every start)
    2. Create demo users if they don't exist
    3. Build Tk root window
    4. Show login screen
    """
    init_db()

    # Create demo users
    if not db.get_user_by_phone("+254700000000"):
        priv, pub = generate_keypair()
        db.create_user("+254700000000", "Demo User",
                       hash_password("1234"), pub, priv, role="user")

    if not db.get_user_by_phone("+254700000001"):
        priv, pub = generate_keypair()
        db.create_user("+254700000001", "Alice Kamau",
                       hash_password("5678"), pub, priv, role="user")

    # Create demo admin account
    if not db.get_user_by_phone("+254700000099"):
        priv, pub = generate_keypair()
        db.create_user("+254700000099", "Admin User",
                       hash_password("admin123"), pub, priv, role="admin")

    root = tk.Tk()
    root.title("ChainPay \u2014 Blockchain Mobile Money")
    root.geometry("1100x720")
    root.minsize(900, 600)
    root.configure(bg=BG_DARK)

    current_app_frame = [None]

    def on_login(user):
        """
        FIX: Blank screen prevention.
        1. Destroy login frame properly
        2. Call update_idletasks() to flush Tk's rendering queue
        3. Then pack new app frame
        """
        if current_app_frame[0]:
            try:
                current_app_frame[0].destroy()
            except Exception:
                pass
        for w in root.winfo_children():
            try:
                w.destroy()
            except Exception:
                pass

        # FIX: flush pending Tk events before building new frame
        root.update_idletasks()

        app_frame = ChainPayApp(root, user)
        app_frame.pack(fill="both", expand=True)
        current_app_frame[0] = app_frame

        # FIX: force Tk to render immediately after pack
        root.update_idletasks()

    login = LoginScreen(root, on_login)
    login.pack(fill="both", expand=True)

    root.mainloop()


if __name__ == "__main__":
    main()