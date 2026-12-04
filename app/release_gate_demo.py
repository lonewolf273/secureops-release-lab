
"""Controlled insecure-code demonstration for Bandit."""

import subprocess


def demo_insecure_command():
    """Demonstrate an unsafe shell execution pattern."""
    return subprocess.run(
        "echo SecureOps Release Gate Demo",
        shell=True,
        capture_output=True,
        text=True,
    )
