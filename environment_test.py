import platform
import sys

# Display a message indicating the environment is ready.
print("Security automation environment is ready.")

# Show the version of Python running this script.
print(f"Python version: {platform.python_version()}")

# Show the operating system.
print(f"Operating system: {platform.system()}")

# Show the path to the Python executable running this script.
print(f"Python executable: {sys.executable}")