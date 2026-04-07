import psutil

class KeyloggerDetector:
    def __init__(self, risk_threshold=2):
        self.risk_threshold = risk_threshold
        self.baseline_processes = set()
        self.suspicious_processes = {}
        self.previous_io = {}
        self.process_cache = {}  # Store reference to psutil.Process objects to properly measure cpu_percent

        self.initialize_baseline()

    def initialize_baseline(self):
        """
        Captures safe baseline of running processes at startup.
        Any process starting AFTER this is considered slightly more suspicious.
        """
        for p in psutil.process_iter(['pid', 'io_counters']):
            try:
                pid = p.info['pid']
                self.baseline_processes.add(pid)
                if p.info.get('io_counters'):
                    self.previous_io[pid] = p.info['io_counters'].read_count + p.info['io_counters'].write_count
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

    def scan_processes(self):
        """
        Continuously monitoring logic designed to be called in a loop (e.g. every 2 seconds).
        Calculates a risk score for each process.
        """
        current_running = []
        current_pids = set()
        
        for p in psutil.process_iter(['pid', 'name', 'memory_percent', 'io_counters']):
            try:
                info = p.info
                pid = info['pid']
                name = info['name'] or "Unknown"
                current_pids.add(pid)
                
                # Exclude core system idles
                if pid in [0, 4]:
                    continue
                    
                # Cache the process object to calculate CPU usage over time
                if pid not in self.process_cache:
                    self.process_cache[pid] = p
                    p.cpu_percent(interval=None) # Initialize the CPU percentage counter
                    cpu = 0.0
                else:
                    cpu = self.process_cache[pid].cpu_percent(interval=None)
                
                info['cpu_percent'] = cpu
                current_running.append(info)
                
                # Known system critical processes that generally won't be keyloggers
                system_critical = ['svchost.exe', 'csrss.exe', 'smss.exe', 'wininit.exe', 'services.exe', 'lsass.exe', 'explorer.exe']
                
                score = 0
                reasons = []
                
                # Apply detections to processes not in the critical core system list, or if they are newly launched processes
                if name.lower() not in system_critical or pid not in self.baseline_processes:
                    
                    # CONDITION 1: Newly started process (+1)
                    if pid not in self.baseline_processes:
                        score += 1
                        reasons.append("New process")
                        
                        # CONDITION 3: Background process (+1) 
                        # As a simplified heuristic, a new process running without obvious large memory footprint might be background
                        # Or simply being a new unverified running task adds intrinsic background risk
                        if "Background" not in "".join(reasons):
                            score += 1
                            reasons.append("Background process")
                    
                    # CONDITION 2: High CPU usage (+1)
                    if cpu > 10.0:
                        score += 1
                        reasons.append(f"High CPU ({cpu:.1f}%)")
                        
                    # CONDITION 4: Frequent activity (+2)
                    if info.get('io_counters'):
                        io = info['io_counters']
                        current_io = io.read_count + io.write_count
                        prev_io = self.previous_io.get(pid, 0)
                        io_diff = current_io - prev_io
                        
                        if io_diff > 5000: # Threshold for high activity (arbitrary for demonstration)
                            score += 2
                            reasons.append("Frequent IO/System activity")
                            
                        self.previous_io[pid] = current_io
                        
                # Ensure we capture if it crossed the threshold
                if score >= self.risk_threshold:
                    # Update or add
                    self.suspicious_processes[pid] = {
                        'name': name,
                        'score': score,
                        'reason': ", ".join(reasons),
                        'cpu': f"{cpu:.1f}%",
                        'mem': f"{info.get('memory_percent', 0.0):.1f}%"
                    }
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
                
        # Clean up terminated processes
        terminated = [p for p in self.suspicious_processes if p not in current_pids]
        for p in terminated:
            del self.suspicious_processes[p]
            
        terminated_cache = [p for p in self.process_cache if p not in current_pids]
        for p in terminated_cache:
            del self.process_cache[p]
            
        return current_running, self.suspicious_processes
