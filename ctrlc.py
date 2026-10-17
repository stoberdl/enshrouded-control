"""Send Ctrl+C to a console process (by PID) so it shuts down and saves."""

import ctypes
import sys

k = ctypes.windll.kernel32
k.FreeConsole()
if not k.AttachConsole(int(sys.argv[1])):
    sys.exit(1)
k.SetConsoleCtrlHandler(None, True)  # don't kill ourselves with it
k.GenerateConsoleCtrlEvent(0, 0)
