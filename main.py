import tkinter as tk
from detector import KeyloggerDetector
from gui import DetectionApp

def main():
    print("[*] Initializing Keylogger Detection System...")
    
    # Initialize the core detector to capture the safe process baseline
    # Any processes running right now are considered normal baseline.
    detector = KeyloggerDetector(risk_threshold=2)
    print("[*] Baseline captured. Monitoring for new threats...")
    
    # Setup Tkinter UI
    root = tk.Tk()
    app = DetectionApp(root, detector)
    
    # Graceful shutdown handler
    def on_closing():
        print("[*] Shutting down Keylogger Detection System...")
        root.destroy()
        
    root.protocol("WM_DELETE_WINDOW", on_closing)
    
    # Start the event loop
    root.mainloop()

if __name__ == "__main__":
    main()
