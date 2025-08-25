import subprocess
import sys
import os

def main():
    """
    Runs both the email analyzer and the streamlit dashboard in parallel.
    """
    python_executable = sys.executable
    streamlit_executable = os.path.join(os.path.dirname(python_executable), 'streamlit')

    print("Starting email analyzer...")
    analyzer_process = subprocess.Popen([python_executable, 'main_analyzer.py'])

    print("Starting dashboard...")
    dashboard_process = subprocess.Popen([streamlit_executable, 'run', 'dashboard_improved.py'])

    analyzer_process.wait()
    dashboard_process.wait()

if __name__ == "__main__":
    main()
