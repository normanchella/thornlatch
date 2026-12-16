"""Drives the real Thornlatch on the synthetic example configs, for the README recording.

Everything shown is real output. Only the typing is staged.

    asciinema rec --headless --window-size 124x30 -c "python docs/demo/record_demo.py" demo.cast
    agg --idle-time-limit 2 --font-size 16 demo.cast docs/demo/demo.gif
"""

import subprocess
import sys
import time

GREEN, DIM, RESET = "\033[32m", "\033[2m", "\033[0m"
CLEAR = "\033[2J\033[H"


def typed(command: str) -> None:
    sys.stdout.write(f"{GREEN}${RESET} ")
    for ch in command:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(0.035)
    sys.stdout.write("\n")
    sys.stdout.flush()
    time.sleep(0.5)


def run(command: str, hold: float) -> None:
    typed(command)
    args = command.split()[1:]  # drop the word "thornlatch"
    subprocess.run([sys.executable, "-m", "thornlatch", *args])
    time.sleep(hold)


def note(text: str) -> None:
    print(f"{DIM}# {text}{RESET}", flush=True)
    time.sleep(1.2)


def scene() -> None:
    sys.stdout.write(CLEAR)
    sys.stdout.flush()


note("An agent's MCP config can hold secrets, unpinned packages and wide-open folders.")
run("thornlatch scan examples/risky-claude.json --brief", hold=5)

scene()
note("Every finding explains itself. Here is one server in full:")
run("thornlatch scan examples/risky-claude.json --server github", hold=6)

scene()
note("It knows Hermes's own settings, and ${VAR} references count as safe:")
run("thornlatch scan examples/hermes-config.yaml --brief", hold=5)

scene()
note("Read-only: it never starts a server, never changes a file, never prints a secret.")
run("thornlatch rules", hold=4)
