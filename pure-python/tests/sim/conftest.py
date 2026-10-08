import importlib.util

# The tests in this directory run on chia-blockchain's in-process simulator
# (SpendSim). In an environment without chia-blockchain they are skipped:
# nothing under tests/sim is collected.
if importlib.util.find_spec("chia") is None:
    collect_ignore_glob = ["*.py"]
