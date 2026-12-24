"""My IDS desktop app - Connect and it watches, Disconnect and it stops.

I built this to feel like 1.1.1.1 WARP: download the project, run this
file, press Connect, and my intrusion detection stays on, watching my
own machine's traffic live. Every flow appears in the table as it
finishes - where it went, how big it was, what my model said about
it. Alerts turn red, suspicious flows turn orange, and clicking a row
shows the reasons. Everything is also saved to the logs folder.

Run it with:  python live_ids.py
On Windows it will ask for administrator rights once (the UAC Yes
tap), because capturing packets needs them. No extra driver install.
"""
import os
import queue
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from live_capture import CaptureEngine, is_admin, relaunch_as_admin  # noqa: E402


class LiveIdsApp:
    def __init__(self, root):
        self.root = root
        root.title("My ML Intrusion Detection - Live")
        root.geometry("1080x640")
        self.engine = None
        self.rows = queue.Queue()
        self.verdicts = {}

        top = ttk.Frame(root, padding=10)
        top.pack(fill="x")
        self.status = ttk.Label(top, text="Disconnected",
                                font=("Segoe UI", 14, "bold"))
        self.status.pack(side="left")
        self.button = ttk.Button(top, text="Connect", width=16,
                                 command=self.toggle)
        self.button.pack(side="right")
        self.relearn_button = ttk.Button(
            top, text="Relearn normal traffic",
            command=self.relearn)
        self.relearn_button.pack(side="right", padx=6)
        self.learn_label = ttk.Label(top, text="")
        self.learn_label.pack(side="right", padx=10)
        self.stats_label = ttk.Label(top, text="")
        self.stats_label.pack(side="right", padx=16)

        columns = ("time", "src", "dst", "protocol", "packets",
                   "bytes", "prediction")
        self.tree = ttk.Treeview(root, columns=columns, show="headings")
        for col, width in zip(columns,
                              (80, 200, 200, 90, 80, 90, 180)):
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=width)
        self.tree.tag_configure("alert", background="#f8d7da")
        self.tree.tag_configure("suspicious", background="#fff3cd")
        self.tree.pack(fill="both", expand=True, padx=10)
        self.tree.bind("<<TreeviewSelect>>", self.show_reasons)

        self.detail = tk.Text(root, height=4, wrap="word")
        self.detail.pack(fill="x", padx=10, pady=6)
        self.detail.insert("1.0",
                           "Press Connect and I start watching my own "
                           "machine's traffic live. Alerts are red, "
                           "suspicious flows are orange. Click any row "
                           "to see why my model said what it said. "
                           "Logs save in the logs folder.")

        bottom = ttk.Frame(root, padding=10)
        bottom.pack(fill="x")
        self.startup_var = tk.BooleanVar(value=self._startup_enabled())
        ttk.Checkbutton(
            bottom, text="Start with Windows",
            variable=self.startup_var,
            command=self.toggle_startup).pack(side="left")
        ttk.Label(bottom,
                  text="I only capture my own machine. "
                       "Encrypted content is never visible - metadata only."
                  ).pack(side="right")

        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(300, self.pump)

    # -- connect / disconnect ----------------------------------------
    def toggle(self):
        if self.engine is None:
            self.connect()
        else:
            self.disconnect()

    def connect(self):
        if not is_admin():
            self.detail.delete("1.0", "end")
            self.detail.insert(
                "1.0", "Capturing packets needs administrator rights. "
                       "I am asking Windows now - press Yes on the "
                       "prompt and I will reopen ready to connect.")
            relaunch_as_admin()
            self.root.after(800, self.root.destroy)
            return
        self.status.config(text="Connecting...")
        self.button.config(state="disabled")
        try:
            self.engine = CaptureEngine(on_flow=self._on_flow)
            self.engine.start()
        except Exception as exc:
            self.engine = None
            self.status.config(text="Disconnected")
            self.button.config(state="normal")
            self.detail.delete("1.0", "end")
            self.detail.insert("1.0", f"I could not start capture: {exc}")
            return
        self.status.config(text="Connected - watching live")
        self.button.config(text="Disconnect", state="normal")
        self.learn_label.config(text=self.engine.learning_status())

    def relearn(self):
        # Forget this machine's learned normal traffic. If connected,
        # learning restarts at once; if not, the next Connect learns.
        if self.engine is not None:
            self.engine.relearn()
            self.learn_label.config(text=self.engine.learning_status())
        else:
            sys.path.insert(0, os.path.join(ROOT, "src"))
            from learning_mode import reset_baseline
            reset_baseline()
            self.learn_label.config(
                text="Normal traffic forgotten - next Connect relearns")
        self.detail.delete("1.0", "end")
        self.detail.insert(
            "1.0", "I forgot this machine's normal traffic. Stage 1 "
                   "keeps guarding; stage 2 learns again from benign "
                   "flows and switches itself back on when done.")

    def disconnect(self):
        if self.engine is not None:
            self.engine.stop()
            self.engine = None
        self.status.config(text="Disconnected")
        self.button.config(text="Connect")
        self.learn_label.config(text="")

    def _on_flow(self, summary, verdict):
        self.rows.put((summary, verdict))

    def pump(self):
        try:
            while True:
                summary, verdict = self.rows.get_nowait()
                tag = ("alert" if verdict["stage"] == 1 else
                       "suspicious" if verdict["stage"] == 2 else "")
                item = self.tree.insert(
                    "", 0,
                    values=(summary["time"], summary["src"],
                            summary["dst"], summary["protocol"],
                            summary["packets"], summary["bytes"],
                            verdict["prediction"]),
                    tags=(tag,))
                self.verdicts[item] = (summary, verdict)
                # Keep the table light: newest 500 flows on screen,
                # everything is in the logs anyway.
                children = self.tree.get_children()
                if len(children) > 500:
                    for old in children[500:]:
                        self.verdicts.pop(old, None)
                        self.tree.delete(old)
        except queue.Empty:
            pass
        if self.engine is not None:
            s = self.engine.stats
            self.stats_label.config(
                text=f"packets {s['packets']} | flows {s['flows']} | "
                     f"alerts {s['alerts']} | suspicious {s['suspicious']}")
            self.learn_label.config(text=self.engine.learning_status())
        self.root.after(300, self.pump)

    def show_reasons(self, _event):
        selected = self.tree.selection()
        if not selected or selected[0] not in self.verdicts:
            return
        summary, verdict = self.verdicts[selected[0]]
        self.detail.delete("1.0", "end")
        self.detail.insert(
            "1.0",
            f"{summary['src']} -> {summary['dst']} "
            f"({summary['protocol']}, {summary['packets']} packets, "
            f"{summary['bytes']} bytes, {summary['duration_s']}s)\n"
            f"My verdict: {verdict['prediction']} "
            f"(anomaly score {verdict['anomaly_score']})\n"
            f"Why: {verdict['reasons'] or 'looks like my normal traffic'}")

    # -- start with Windows ------------------------------------------
    def _startup_path(self):
        appdata = os.environ.get("APPDATA", "")
        return os.path.join(
            appdata, "Microsoft", "Windows", "Start Menu", "Programs",
            "Startup", "MyLiveIDS.bat")

    def _startup_enabled(self):
        return sys.platform.startswith("win") and os.path.exists(
            self._startup_path())

    def toggle_startup(self):
        if not sys.platform.startswith("win"):
            return
        path = self._startup_path()
        if self.startup_var.get():
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f'@echo off\ncd /d "{ROOT}"\n'
                         f'start "" "{sys.executable}" '
                         f'"{os.path.join(ROOT, "live_ids.py")}"\n')
        elif os.path.exists(path):
            os.remove(path)

    def on_close(self):
        self.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    app = LiveIdsApp(window)
    if "--connect" in sys.argv and is_admin():
        window.after(500, app.connect)
    window.mainloop()
