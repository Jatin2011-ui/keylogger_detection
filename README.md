# Keylogger Detection System

## Overview
The Keylogger Detection System is a Python-based utility tailored to monitor, identify, and securely terminate malicious or overly suspicious background processes such as keyloggers. Utilizing behavioral heuristics, continuous activity baselining, and a risk-scoring engine, this tool analyzes running mechanisms in real-time. Paired with an interactive Tkinter graphical user interface (GUI), it allows users to monitor real-time system process stats and manually remediate flagged processes.

## Files Structure

- **`main.py`**
  The entry point of the application. It initializes the baseline capture by invoking the `KeyloggerDetector` to fingerprint safe processes before starting up the GUI application.
  
- **`detector.py`**
  The core process analysis engine. Driven by `psutil`, it actively monitors processes against heuristics such as initial discovery timing, excessive background I/O operations, and abnormal CPU footprints. Offending processes are flagged with an accumulated risk score.

- **`gui.py`**
  Constitutes the interactive `Tkinter` application that segments the system into two panels: one for safe running processes and another for flagged/suspicious ones. Users can examine reasoning metrics and invoke kill protocols securely.

- **`utils.py`**
  Handles localized utility functions such as logging warnings to the localized `logs.txt` and performing secure application termination commands tied to user interfaces.

- **`loop.py`**
  An example simulation logic that runs a basic, infinite loop to produce noticeable background process overhead to test the dynamic catching capability of the module.

- **`requirements.txt`**
  Lists the environmental package dependencies essential for this software, most notably `psutil`.

- **`logs.txt`**
  An automatically generated audit file that persistently stores historical information regarding processes that exceeded the risk threshold.

## Requirements
Ensure you have the compatible Python version installed on your device. The primary package requirement lies in `psutil`. You can install the correct dependencies by running:

```bash
pip install -r requirements.txt
```

## Running the Application
To run the Keylogger Detection System, execute the main entry point (It is strongly recommended to run this with proper administrative system permissions for process interference controls to work locally):

```bash
python main.py
```
