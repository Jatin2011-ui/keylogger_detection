import tkinter as tk
from tkinter import ttk, messagebox
from utils import kill_process, log_suspicious_activity

class DetectionApp:
    def __init__(self, root, detector):
        self.root = root
        self.detector = detector
        self.root.title("Keylogger Detection System")
        self.root.geometry("900x600")
        
        # Style
        style = ttk.Style()
        if 'clam' in style.theme_names():
            style.theme_use('clam')
        style.configure("Treeview", rowheight=25)
        
        self.build_ui()
        
        self.reported_pids = set() # To avoid duplicate logging
        
        # Start Scanning Loop
        self.refresh_processes()

    def build_ui(self):
        # Layout Frames
        top_frame = tk.Frame(self.root, bg="#f0f0f0", pady=10)
        top_frame.pack(fill=tk.X)
        tk.Label(top_frame, text="Real-Time Keylogger Detection", font=("Arial", 16, "bold"), bg="#f0f0f0").pack()
        
        main_frame = tk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left Panel - Running Processes
        left_frame = tk.Frame(main_frame)
        tk.Label(left_frame, text="Running Processes", font=("Arial", 12, "bold")).pack(anchor="w")
        
        self.proc_tree = ttk.Treeview(left_frame, columns=("PID", "Name", "CPU", "Mem"), show="headings")
        self.proc_tree.heading("PID", text="PID")
        self.proc_tree.heading("Name", text="Name")
        self.proc_tree.heading("CPU", text="CPU %")
        self.proc_tree.heading("Mem", text="Mem %")
        
        self.proc_tree.column("PID", width=60, anchor=tk.CENTER)
        self.proc_tree.column("Name", width=150)
        self.proc_tree.column("CPU", width=60, anchor=tk.CENTER)
        self.proc_tree.column("Mem", width=60, anchor=tk.CENTER)
        
        proc_scroll = ttk.Scrollbar(left_frame, orient=tk.VERTICAL, command=self.proc_tree.yview)
        self.proc_tree.configure(yscroll=proc_scroll.set)
        
        self.proc_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        proc_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        main_frame.add(left_frame, minsize=350)
        
        # Right Panel - Suspicious Alerts
        right_frame = tk.Frame(main_frame)
        tk.Label(right_frame, text="Suspicious Alerts ⚠️", font=("Arial", 12, "bold"), fg="red").pack(anchor="w")
        
        self.alert_tree = ttk.Treeview(right_frame, columns=("PID", "Name", "Reason"), show="headings")
        self.alert_tree.heading("PID", text="PID")
        self.alert_tree.heading("Name", text="Name")
        self.alert_tree.heading("Reason", text="Detection Reason")
        
        self.alert_tree.column("PID", width=60, anchor=tk.CENTER)
        self.alert_tree.column("Name", width=120)
        self.alert_tree.column("Reason", width=250)
        
        self.alert_tree.tag_configure('suspicious', background='#ffcccc')
        self.proc_tree.tag_configure('safe', background='#ccffcc')
        
        alert_scroll = ttk.Scrollbar(right_frame, orient=tk.VERTICAL, command=self.alert_tree.yview)
        self.alert_tree.configure(yscroll=alert_scroll.set)
        
        self.alert_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        alert_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        main_frame.add(right_frame, minsize=400)
        
        # Button frame
        btn_frame = tk.Frame(self.root, pady=10)
        btn_frame.pack(fill=tk.X)
        
        kill_btn = tk.Button(btn_frame, text="Kill Process ⚔️", bg="red", fg="white", font=("Arial", 11, "bold"), width=20, command=self.on_kill_process)
        kill_btn.pack(pady=5)

    def refresh_processes(self):
        """Fetch processes from detector and update GUI every 2 seconds"""
        running, suspicious = self.detector.scan_processes()
        
        # Clear existing entries
        for item in self.proc_tree.get_children():
            self.proc_tree.delete(item)
        for item in self.alert_tree.get_children():
            self.alert_tree.delete(item)
            
        # Refill running
        for p in running:
            # Check if it was tagged suspicious
            if p['pid'] not in suspicious:
                cpu = p.get('cpu_percent', 0.0)
                mem = p.get('memory_percent', 0.0)
                self.proc_tree.insert("", tk.END, values=(p['pid'], p['name'], f"{cpu:.1f}", f"{mem:.1f}"), tags=('safe',))
            
        # Refill suspicious and popups
        new_alert = False
        for pid, data in suspicious.items():
            self.alert_tree.insert("", tk.END, values=(pid, data['name'], data['reason']), tags=('suspicious',))
            
            # Log and flag a newly found threat
            if pid not in self.reported_pids:
                log_suspicious_activity(pid, data['name'], data['reason'])
                self.reported_pids.add(pid)
                new_alert = True
                
        # Optional: Flash a notification on new alert (could be annoying so we just rely on visual red list)
        
        # Schedule next refresh in 2 seconds (2000 ms)
        self.root.after(2000, self.refresh_processes)
        
    def on_kill_process(self):
        """Handler for manual process termination"""
        selected_item = self.alert_tree.selection()
        if not selected_item:
            messagebox.showwarning("Selection Error", "Please select a suspicious process from the Alerts panel.")
            return
            
        item_values = self.alert_tree.item(selected_item[0], "values")
        if item_values:
            pid = int(item_values[0])
            name = item_values[1]
            
            confirm = messagebox.askyesno("Confirm Termination", f"Are you sure you want to terminate '{name}' (PID: {pid})?\n\nThis may close an application forcefully.")
            if confirm:
                success, msg = kill_process(pid)
                if success:
                    messagebox.showinfo("Success", msg)
                else:
                    messagebox.showerror("Termination Failed", msg)
