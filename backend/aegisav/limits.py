"""Process-wide input budgets. Candidate large mode requires acceptance testing."""
import os
MIB=1024**2
def large_mode():
    value=os.environ.get("AEGISAV_LARGE_FILES","0")
    if value not in ("0","1"): raise ValueError("Invalid large-file profile")
    return value=="1"
def file_limit(): return (48 if large_mode() else 16)*MIB
def task_limit(): return (64 if large_mode() else 32)*MIB
def request_limit(): return (88 if large_mode() else 45)*MIB
