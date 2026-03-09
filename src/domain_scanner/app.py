from __future__ import annotations

import asyncio
import queue
import threading
from datetime import datetime
from pathlib import Path
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser

import customtkinter as ctk

from .config import ScanConfig, TLD_OPTIONS
from .reporting import export_html_report
from .scanner import DomainScanner, SCAN_PROFILES
from .storage import ScanRunSummary, Storage


class DomainScannerApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DomainScanner - 3-letter domain finder")
        self.geometry("1360x860")
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.config_obj = ScanConfig()
        self.storage = Storage(self.config_obj.db_path)
        self.scanner = DomainScanner(self.config_obj, self.storage)

        self._msg_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._scan_thread: threading.Thread | None = None
        self._active_scan_id: int | None = None
        self._scan_started_perf: float | None = None

        self.tld_vars: dict[str, tk.BooleanVar] = {tld: tk.BooleanVar(value=True) for tld in TLD_OPTIONS}
        self.status_filter_var = tk.StringVar(value="all")
        self.search_var = tk.StringVar(value="")
        self.mode_var = tk.StringVar(value="fast")

        self._build_ui()
        self.refresh_runs()
        self.after(100, self._process_queue)

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsw", padx=0, pady=0)
        sidebar.grid_rowconfigure(11, weight=1)

        ctk.CTkLabel(sidebar, text="DomainScanner", font=ctk.CTkFont(size=26, weight="bold")).grid(
            row=0, column=0, padx=16, pady=(20, 8), sticky="w"
        )
        ctk.CTkLabel(sidebar, text="Ricerca estesa domini 3 lettere", text_color="gray80").grid(
            row=1, column=0, padx=16, pady=(0, 16), sticky="w"
        )

        ctk.CTkLabel(sidebar, text="Modalita'").grid(row=2, column=0, padx=16, pady=(4, 4), sticky="w")
        self.mode_combo = ctk.CTkComboBox(sidebar, values=list(SCAN_PROFILES.keys()), variable=self.mode_var)
        self.mode_combo.grid(row=3, column=0, padx=16, pady=(0, 12), sticky="ew")

        ctk.CTkLabel(sidebar, text="TLD").grid(row=4, column=0, padx=16, pady=(4, 4), sticky="w")
        tld_frame = ctk.CTkFrame(sidebar)
        tld_frame.grid(row=5, column=0, padx=16, pady=(0, 12), sticky="ew")

        for i, tld in enumerate(TLD_OPTIONS):
            ctk.CTkCheckBox(
                tld_frame,
                text=f".{tld}",
                variable=self.tld_vars[tld],
                onvalue=True,
                offvalue=False,
            ).grid(row=i, column=0, padx=10, pady=6, sticky="w")

        self.start_btn = ctk.CTkButton(sidebar, text="Start Scan", command=self.start_scan)
        self.start_btn.grid(row=6, column=0, padx=16, pady=(8, 8), sticky="ew")

        self.recheck_btn = ctk.CTkButton(sidebar, text="Re-check uncertain", command=self.recheck_uncertain)
        self.recheck_btn.grid(row=7, column=0, padx=16, pady=(0, 8), sticky="ew")

        self.cancel_btn = ctk.CTkButton(sidebar, text="Cancel", fg_color="#8b2e2e", command=self.cancel_scan, state="disabled")
        self.cancel_btn.grid(row=8, column=0, padx=16, pady=(0, 8), sticky="ew")

        self.export_btn = ctk.CTkButton(sidebar, text="Export CSV", command=self.export_current_scan)
        self.export_btn.grid(row=9, column=0, padx=16, pady=(0, 16), sticky="ew")

        self.report_btn = ctk.CTkButton(sidebar, text="Export HTML Report", command=self.export_html_report_current_scan)
        self.report_btn.grid(row=10, column=0, padx=16, pady=(0, 16), sticky="ew")

        self.progress = ctk.CTkProgressBar(sidebar)
        self.progress.grid(row=12, column=0, padx=16, pady=(12, 4), sticky="ew")
        self.progress.set(0)

        self.progress_label = ctk.CTkLabel(sidebar, text="Ready", text_color="gray80")
        self.progress_label.grid(row=13, column=0, padx=16, pady=(0, 20), sticky="w")

        main = ctk.CTkFrame(self)
        main.grid(row=0, column=1, sticky="nsew", padx=14, pady=14)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(2, weight=1)

        top = ctk.CTkFrame(main)
        top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))
        top.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(top, text="Storico scansioni").grid(row=0, column=0, padx=8, pady=8, sticky="w")
        ctk.CTkButton(top, text="Refresh", width=90, command=self.refresh_runs).grid(row=0, column=2, padx=8, pady=8, sticky="e")

        self.runs_combo = ctk.CTkComboBox(top, values=[""], command=self._on_run_selected)
        self.runs_combo.grid(row=0, column=1, padx=8, pady=8, sticky="ew")

        filters = ctk.CTkFrame(main)
        filters.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 6))
        filters.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(filters, text="Stato").grid(row=0, column=0, padx=8, pady=8)
        status_values = ["all", "available", "registered", "uncertain", "error"]
        self.status_combo = ctk.CTkComboBox(filters, values=status_values, variable=self.status_filter_var, command=lambda _: self.load_results())
        self.status_combo.grid(row=0, column=1, padx=8, pady=8)

        ctk.CTkLabel(filters, text="Search").grid(row=0, column=2, padx=8, pady=8)
        search_entry = ctk.CTkEntry(filters, textvariable=self.search_var, placeholder_text="es: abc.com")
        search_entry.grid(row=0, column=3, padx=8, pady=8, sticky="ew")
        search_entry.bind("<KeyRelease>", lambda _: self.load_results())

        self.stats_label = ctk.CTkLabel(main, text="")
        self.stats_label.grid(row=3, column=0, sticky="w", padx=12, pady=(4, 10))

        table_frame = ctk.CTkFrame(main)
        table_frame.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 4))
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)

        cols = ("domain", "status", "confidence", "attempt", "checked_at", "http", "latency", "error")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings")
        for col in cols:
            self.tree.heading(col, text=col)

        self.tree.column("domain", width=220)
        self.tree.column("status", width=90)
        self.tree.column("confidence", width=85)
        self.tree.column("attempt", width=70)
        self.tree.column("checked_at", width=210)
        self.tree.column("http", width=70)
        self.tree.column("latency", width=90)
        self.tree.column("error", width=470)

        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")

    def _set_running(self, running: bool) -> None:
        self.start_btn.configure(state="disabled" if running else "normal")
        self.recheck_btn.configure(state="disabled" if running else "normal")
        self.cancel_btn.configure(state="normal" if running else "disabled")
        self.report_btn.configure(state="disabled" if running else "normal")

    def start_scan(self) -> None:
        if self._scan_thread and self._scan_thread.is_alive():
            messagebox.showinfo("Scan in corso", "Una scansione e' gia' in esecuzione.")
            return

        selected_tlds = [tld for tld, var in self.tld_vars.items() if var.get()]
        if not selected_tlds:
            messagebox.showwarning("Nessun TLD", "Seleziona almeno un TLD.")
            return

        mode = self.mode_var.get()
        self._scan_started_perf = time.perf_counter()
        self.progress.set(0)
        self.progress_label.configure(text=f"Preparazione scansione ({mode})...")
        self._set_running(True)

        def runner() -> None:
            async def run() -> None:
                try:
                    scan_id = await self.scanner.run_scan(selected_tlds, mode=mode, progress_cb=self._progress_callback)
                    self._msg_queue.put(("scan_done", scan_id))
                except Exception as exc:
                    self._msg_queue.put(("scan_error", str(exc)))

            asyncio.run(run())

        self._scan_thread = threading.Thread(target=runner, daemon=True)
        self._scan_thread.start()

    def recheck_uncertain(self) -> None:
        if self._scan_thread and self._scan_thread.is_alive():
            messagebox.showinfo("Scan in corso", "Attendi la fine della scansione corrente.")
            return

        if not self._active_scan_id:
            messagebox.showwarning("Nessuna scansione", "Seleziona una scansione da ricontrollare.")
            return

        mode = self.mode_var.get() if self.mode_var.get() != "fast" else "balanced"
        self._scan_started_perf = time.perf_counter()
        self.progress.set(0)
        self.progress_label.configure(text=f"Re-check uncertain in corso ({mode})...")
        self._set_running(True)

        source_scan_id = self._active_scan_id

        def runner() -> None:
            async def run() -> None:
                try:
                    scan_id = await self.scanner.run_recheck_uncertain(
                        source_scan_id=source_scan_id,
                        mode=mode,
                        progress_cb=self._progress_callback,
                    )
                    self._msg_queue.put(("scan_done", scan_id))
                except Exception as exc:
                    self._msg_queue.put(("scan_error", str(exc)))

            asyncio.run(run())

        self._scan_thread = threading.Thread(target=runner, daemon=True)
        self._scan_thread.start()

    def cancel_scan(self) -> None:
        self.scanner.request_cancel()
        self.progress_label.configure(text="Richiesta cancellazione...")

    def _progress_callback(self, completed: int, total: int) -> None:
        self._msg_queue.put(("progress", (completed, total)))

    def _process_queue(self) -> None:
        while not self._msg_queue.empty():
            event, payload = self._msg_queue.get()
            if event == "progress":
                completed, total = payload  # type: ignore[assignment]
                ratio = (completed / total) if total else 0
                self.progress.set(ratio)
                self.progress_label.configure(text=self._build_progress_text(completed, total))
            elif event == "scan_done":
                self._active_scan_id = int(payload)
                self.progress_label.configure(text=f"Scansione completata (ID {payload})")
                self._scan_started_perf = None
                self._set_running(False)
                self.refresh_runs(select_scan_id=self._active_scan_id)
                self.load_results()
            elif event == "scan_error":
                self.progress_label.configure(text="Errore durante scansione")
                self._scan_started_perf = None
                self._set_running(False)
                messagebox.showerror("Errore", str(payload))

        self.after(100, self._process_queue)

    def refresh_runs(self, select_scan_id: int | None = None) -> None:
        runs = self.storage.list_scan_runs(limit=100)
        values = [self._run_label(r) for r in runs]
        if not values:
            values = [""]
        self.runs_combo.configure(values=values)

        if select_scan_id is not None:
            for v in values:
                if v.startswith(f"#{select_scan_id} "):
                    self.runs_combo.set(v)
                    break
            self._active_scan_id = select_scan_id
        elif values[0]:
            self.runs_combo.set(values[0])
            self._active_scan_id = self._extract_scan_id(values[0])

    def _run_label(self, run: ScanRunSummary) -> str:
        try:
            dt = datetime.fromisoformat(run.started_at.replace("Z", "+00:00"))
            readable = dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            readable = run.started_at

        source = f" <- #{run.source_scan_id}" if run.source_scan_id else ""
        return f"#{run.scan_id} {readable} [{run.scan_type}/{run.mode}] ({run.completed_checks}/{run.total_checks}){source}"

    def _extract_scan_id(self, value: str) -> int | None:
        if not value.startswith("#"):
            return None
        try:
            return int(value.split(" ", 1)[0].replace("#", ""))
        except Exception:
            return None

    def _on_run_selected(self, value: str) -> None:
        self._active_scan_id = self._extract_scan_id(value)
        self.load_results()

    def load_results(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

        if not self._active_scan_id:
            return

        rows = self.storage.get_results(
            scan_id=self._active_scan_id,
            status_filter=self.status_filter_var.get(),
            query=self.search_var.get().strip().lower() or None,
            limit=4000,
        )

        for row in rows:
            self.tree.insert(
                "",
                "end",
                values=(
                    row["domain"],
                    row["status"],
                    row["confidence"],
                    row["attempt"],
                    row["checked_at"],
                    row["http_status"] or "",
                    row["latency_ms"] or "",
                    row["error"] or "",
                ),
            )

        counts = self.storage.get_status_counts(self._active_scan_id)
        self.stats_label.configure(
            text=(
                f"available: {counts['available']} | registered: {counts['registered']} | "
                f"uncertain: {counts['uncertain']} | error: {counts['error']}"
            )
        )

    def export_current_scan(self) -> None:
        if not self._active_scan_id:
            messagebox.showwarning("Nessuna scansione", "Seleziona una scansione da esportare.")
            return

        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = filedialog.asksaveasfilename(
            title="Export CSV",
            defaultextension=".csv",
            initialfile=f"scan_{self._active_scan_id}_{now}.csv",
            filetypes=[("CSV", "*.csv")],
        )
        if not output:
            return

        count = self.storage.export_scan_to_csv(self._active_scan_id, Path(output))
        messagebox.showinfo("Export completato", f"Esportate {count} righe in:\n{output}")

    def export_html_report_current_scan(self) -> None:
        if not self._active_scan_id:
            messagebox.showwarning("Nessuna scansione", "Seleziona una scansione per il report.")
            return

        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = filedialog.asksaveasfilename(
            title="Export HTML Report",
            defaultextension=".html",
            initialfile=f"report_scan_{self._active_scan_id}_{now}.html",
            filetypes=[("HTML", "*.html")],
        )
        if not output:
            return

        report_path = Path(output)
        export_html_report(self.storage, self._active_scan_id, report_path)
        messagebox.showinfo("Report generato", f"Report HTML salvato in:\n{report_path}")
        webbrowser.open(report_path.resolve().as_uri())

    def _build_progress_text(self, completed: int, total: int) -> str:
        if not total:
            return "Progress: 0/0"

        if self._scan_started_perf is None or completed <= 0:
            return f"Progress: {completed}/{total}"

        elapsed = max(0.001, time.perf_counter() - self._scan_started_perf)
        rate = completed / elapsed
        remaining = max(0, total - completed)
        eta_seconds = int(remaining / rate) if rate > 0 else 0
        return (
            f"Progress: {completed}/{total} | {rate:.1f} chk/s | "
            f"ETA {self._fmt_duration(eta_seconds)}"
        )

    def _fmt_duration(self, seconds: int) -> str:
        minutes, sec = divmod(max(0, seconds), 60)
        hours, minutes = divmod(minutes, 60)
        if hours:
            return f"{hours:02d}:{minutes:02d}:{sec:02d}"
        return f"{minutes:02d}:{sec:02d}"

    def destroy(self) -> None:
        try:
            self.storage.close()
        finally:
            super().destroy()


def main() -> None:
    app = DomainScannerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
