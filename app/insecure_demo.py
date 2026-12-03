
import subprocess


def run_demo_command():
    # Intentionally insecure example for CI testing.
    # Do not use shell=True with untrusted input.
    subprocess.run("echo SecureOps", shell=True, check=True)
