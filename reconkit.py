#!/usr/bin/env python3
"""reconkit - small recon CLI for authorised testing.

The code lives in the reconkit/ package next to this file. This shim keeps
`python reconkit.py ...` working exactly as before.
"""
import sys

from reconkit.cli import main

if __name__ == "__main__":
    sys.exit(main())
