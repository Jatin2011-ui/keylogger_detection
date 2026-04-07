import psutil
import datetime
import os

LOG_FILE = "logs.txt"

def log_suspicious_activity(pid, name, reason):
    """
    Logs suspicious activity to a text file with a timestamp.
    """
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] ALERT: Process '{name}' (PID: {pid}) flagged as suspicious. Reason: {reason}\n"
    
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_entry)
        
def kill_process(pid):
    """
    Attempts to forcefully terminate a running process by its PID.
    Provides safety checks and uses psutil.
    """
    try:
        p = psutil.Process(pid)
        p.terminate()
        p.wait(timeout=3)
        return True, f"Process {pid} terminated successfully."
    except psutil.NoSuchProcess:
        return False, "Process does not exist anymore."
    except psutil.AccessDenied:
        return False, "Access denied. Run the application as an administrator."
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"
