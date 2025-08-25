# Sublime Email Automation

## Overview

This project automates the analysis of `.eml` email files. It uses the Sublime Security web analyzer to determine if an email is malicious, suspicious, or benign. The results are stored in a local SQLite database and can be viewed in a Streamlit web dashboard.

## Features

*   **Automated Email Analysis**: Automatically analyzes `.eml` files dropped into a specified folder.
*   **Web-Based Dashboard**: View analysis results, including verdicts, sender domains, and WHOIS information, in a user-friendly web interface.
*   **Detailed Telemetry**: Captures screenshots of the analysis, extracts text with OCR, and performs domain analysis.
*   **File Monitoring**: Uses a watchdog to monitor a directory for new email files to analyze.

## Prerequisites

*   Python 3.7+
*   Tesseract OCR: This project uses `pytesseract` to perform Optical Character Recognition (OCR) on screenshots of the analysis. You will need to install Tesseract OCR on your system. You can find installation instructions here: [Tesseract OCR Installation](https://github.com/tesseract-ocr/tessdoc/blob/main/Installation.md)

## Setup

1.  **Clone the repository** (or download and extract the project files).
2.  **Create a virtual environment**:
    ```bash
    python3 -m venv .venv
    source .venv/bin/activate
    ```
3.  **Install the dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

## How to Run

To run the application, execute the `main.py` script:

```bash
python main.py
```

This will start both the file monitoring script (`main_analyzer.py`) and the Streamlit dashboard (`dashboard_improved.py`).

You can access the dashboard in your web browser at `http://localhost:8501`.

## How it Works

1.  **Dropzone**: Place your `.eml` files into the `dropzone` directory.
2.  **Analysis**: The `main_analyzer.py` script will detect the new files, upload them to the Sublime Security analyzer, and save the results to the `email_analysis.db` SQLite database.
3.  **Post-Dropzone**: After analysis, the `.eml` files are moved to the `post_dropzone` directory.
4.  **Dashboard**: The `dashboard_improved.py` script runs a Streamlit web server that displays the data from the `email_analysis.db` database. The dashboard provides a summary of the analysis, including verdicts, sender domains, and other details.

## Author

*   **Animesh Roy**
    *   Email: [mail@anir0y.in](mailto:mail@anir0y.in)
    *   Website: [anir0y.in](https://anir0y.in)