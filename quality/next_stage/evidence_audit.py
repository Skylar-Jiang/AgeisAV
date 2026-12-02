"""Backward-compatible standalone entry point for the installed audit implementation."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'backend'))
from aegisav.evidence_audit import *
if __name__ == '__main__':
    main()
