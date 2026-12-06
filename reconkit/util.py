"""reconkit.util - small helpers shared by the package."""

import time

VERBOSE = False    # set by --verbose: prefix every step with the time


def log(step, message, quiet=False):
    if quiet:
        return
    if VERBOSE:
        print(f"{time.strftime('%H:%M:%S')} [{step}] {message}", flush=True)
    else:
        print(f"[{step}] {message}", flush=True)

def normalise(name, domain):
    name = name.strip().lower().strip(".")
    if name.startswith("*."):
        name = name[2:]
    if name.endswith("." + domain) or name == domain:
        return name
    return None

def human_size(count):
    for unit in ("B", "kB", "MB"):
        if count < 1024 or unit == "MB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count / 1.0:.1f} {unit}"
        count /= 1024.0
    return f"{count:.1f} MB"
