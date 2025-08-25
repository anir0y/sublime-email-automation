import os
import io
import re
import shutil
import time
import sqlite3
import json
import base64
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from webdriver_manager.chrome import ChromeDriverManager
import pytesseract
from PIL import Image
import whois
import requests
try:
    import tldextract
except Exception:
    tldextract = None
from datetime import datetime, timedelta, UTC
import email
from email.utils import parsedate_to_datetime

# --- Configuration ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DROPZONE_DIR = os.path.join(BASE_DIR, "dropzone")
POST_DROPZONE_DIR = os.path.join(BASE_DIR, "post_dropzone")
DB_FILE = os.path.join(BASE_DIR, "email_analysis.db")
VERDICT_SS_DIR = os.path.join(BASE_DIR, "verdict_ss") # Changed from verdit_ss to verdict_ss for typo

# --- Database Setup ---
def setup_database():
    """Create the SQLite database and table if they don't exist."""
    # Create screenshot directory
    if not os.path.exists(VERDICT_SS_DIR):
        os.makedirs(VERDICT_SS_DIR)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            verdict TEXT NOT NULL,
            flagged_rules TEXT, 
            full_response TEXT,
            screenshot_path TEXT,
            domain_analysis TEXT
        )
    """)
    # Domain cache for WHOIS/RDAP results to keep lookups consistent and reduce rate limiting
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS domain_cache (
            domain TEXT PRIMARY KEY,
            whois_available INTEGER,
            whois_source TEXT,
            whois_info TEXT,
            creation_date TEXT,
            updated_date TEXT,
            updated_at TEXT
        )
    """)

    # Migrations for domain_cache if older versions exist
    cursor.execute("PRAGMA table_info(domain_cache)")
    dc_columns = [c[1] for c in cursor.fetchall()]
    if 'updated_date' not in dc_columns:
        try:
            cursor.execute('ALTER TABLE domain_cache ADD COLUMN updated_date TEXT')
        except Exception:
            pass
    # Check if columns exist before adding them
    cursor.execute("PRAGMA table_info(analysis_results)")
    columns = [column[1] for column in cursor.fetchall()]
    if 'screenshot_path' not in columns:
        cursor.execute('ALTER TABLE analysis_results ADD COLUMN screenshot_path TEXT')
    if 'domain_analysis' not in columns:
        cursor.execute('ALTER TABLE analysis_results ADD COLUMN domain_analysis TEXT')

    conn.commit()
    conn.close()

def save_to_db(file_path, verdict, screenshot_path, domain_analysis_result, full_response=None):
    """Saves analysis results to the SQLite database."""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    # Provide empty placeholders for fields not provided by OCR
    cursor.execute(
        "INSERT INTO analysis_results (filename, timestamp, verdict, flagged_rules, full_response, screenshot_path, domain_analysis) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            os.path.basename(file_path),
            time.strftime("%Y-%m-%d %H:%M:%S"),
            verdict,
            json.dumps([]),  # Empty list for flagged_rules
            json.dumps(full_response or {}), # Store OCR and other telemetry
            screenshot_path,
            json.dumps(domain_analysis_result)
        ),
    )
    conn.commit()
    conn.close()

# --- Domain cache helpers ---
def cache_get_domain(domain: str):
    try:
        conn = sqlite3.connect(DB_FILE)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT domain, whois_available, whois_source, whois_info, creation_date, updated_date FROM domain_cache WHERE domain = ?", (domain,))
        row = cur.fetchone()
        conn.close()
        if not row:
            return None
        out = {
            "whois_available": bool(row["whois_available"]),
            "whois_source": row["whois_source"],
            "whois_info": row["whois_info"],
            "creation_date": None,
            "updated_date": None,
        }
        if row["creation_date"]:
            try:
                out["creation_date"] = datetime.fromisoformat(row["creation_date"])  # may include tz
            except Exception:
                out["creation_date"] = row["creation_date"]
        if row["updated_date"]:
            try:
                out["updated_date"] = datetime.fromisoformat(row["updated_date"])  # may include tz
            except Exception:
                out["updated_date"] = row["updated_date"]
        return out
    except Exception:
        return None

def cache_put_domain(domain: str, data: dict):
    try:
        conn = sqlite3.connect(DB_FILE)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO domain_cache (domain, whois_available, whois_source, whois_info, creation_date, updated_date, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(domain) DO UPDATE SET
                whois_available=excluded.whois_available,
                whois_source=excluded.whois_source,
                whois_info=excluded.whois_info,
                creation_date=excluded.creation_date,
                updated_date=excluded.updated_date,
                updated_at=excluded.updated_at
            """,
            (
                domain,
                1 if data.get("whois_available") else 0,
                data.get("whois_source"),
                data.get("whois_info"),
                data.get("creation_date").isoformat() if isinstance(data.get("creation_date"), datetime) else (data.get("creation_date") or None),
                data.get("updated_date").isoformat() if isinstance(data.get("updated_date"), datetime) else (data.get("updated_date") or None),
                datetime.now(UTC).isoformat(timespec='seconds'),
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

# --- Browser Analysis Logic ---
def get_verdict_from_browser(file_path):
    """Uses Selenium and OCR to get a verdict from the Sublime web analyzer."""
    print("Setting up ChromeDriver...")
    service = Service(ChromeDriverManager().install())
    options = webdriver.ChromeOptions()
    options.add_argument("--headless")
    options.add_argument("--window-size=1920,1080") # Set a default window size
    driver = webdriver.Chrome(service=service, options=options)
    verdict = "Error"
    screenshot_path = None
    domain_analysis_result = {}
    full_response = {}

    try:
        driver.get("https://analyzer.sublime.security/")
        file_input = WebDriverWait(driver, 10).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, "input[type='file']"))
        )
        
        print(f"Uploading file: {os.path.basename(file_path)}...")
        file_input.send_keys(file_path)

        # Wait for the file input element to become stale (disappear), indicating upload/processing started
        print("Waiting for file upload to complete...")
        WebDriverWait(driver, 60).until(EC.staleness_of(file_input))

        # Now wait for the verdict text to appear on the new page
        print("Waiting for analysis results to load...")
        WebDriverWait(driver, 60).until(
            EC.presence_of_element_located((By.XPATH, "//*[contains(text(), 'Verdict')]"))
        )
        time.sleep(5) # Give it a moment to fully render

        # Get email date for screenshot name
        email_date_utc = None
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            msg = email.message_from_string(f.read())
            date_header = msg.get('Date')
            if date_header:
                email_date_utc = parsedate_to_datetime(date_header).strftime('%Y-%m-%dT%H-%M-%S_UTC')

        if not email_date_utc:
            email_date_utc = datetime.now(UTC).strftime('%Y-%m-%dT%H-%M-%S_UTC')
        
        screenshot_filename = f"{email_date_utc}.png"
        screenshot_path = os.path.join(VERDICT_SS_DIR, screenshot_filename)

        # Full page screenshot by resizing window to page height with extra margin and double-check
        def doc_height():
            return driver.execute_script(
                "return Math.max(document.body.scrollHeight, document.documentElement.scrollHeight, document.body.offsetHeight, document.documentElement.offsetHeight)"
            )

        try:
            h1 = int(doc_height())
        except Exception:
            h1 = 2000

        # First expand
        driver.set_window_size(1920, max(1200, h1 + 800))
        time.sleep(0.6)

        # Scroll to bottom to force lazy content to render
        try:
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(0.5)
        except Exception:
            pass

        # Recompute after scroll; add generous padding to ensure footer content (e.g., 'Sender Domain') is visible
        try:
            h2 = int(doc_height())
        except Exception:
            h2 = h1

        target_h = max(h1, h2) + 1600  # extra space to capture very bottom sections
        # Cap to prevent extreme sizes from crashing Chrome but keep large enough for long pages
        target_h = min(target_h, 30000)
        driver.set_window_size(1920, max(1400, target_h))
        time.sleep(1.0)

        driver.save_screenshot(screenshot_path)
        print(f"Saved screenshot to {screenshot_path}")

        extracted_text = pytesseract.image_to_string(Image.open(screenshot_path))
        # Avoid printing full OCR to terminal; keep it in telemetry only
        print("OCR log captured.")

        if "malicious" in extracted_text.lower():
            verdict = "Malicious"
        elif "suspicious" in extracted_text.lower():
            verdict = "Suspicious"
        elif "benign" in extracted_text.lower():
            verdict = "Benign"
        else:
            verdict = "Unknown Verdict"

        # Build telemetry payload from OCR and screenshot stage
        full_response = {
            "ocr_text": extracted_text,
            "screenshot_path": screenshot_path,
            "detected_verdict": verdict,
        }

        # Domain analysis from OCR text
        def extract_sender_domain_from_ocr(text: str) -> str | None:
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            email_re = re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
            domain_re = re.compile(r"\b([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

            # Special case: freemail provider hint includes an email
            for l in lines:
                if "freemail provider" in l.lower():
                    m = email_re.search(l)
                    if m:
                        return m.group(2).lower()

            # Look near "sender domain" label
            for i, l in enumerate(lines):
                if "sender domain" in l.lower():
                    chunk = " ".join(lines[i + 1 : i + 4])
                    m = email_re.search(chunk)
                    if m:
                        return m.group(2).lower()
                    m = domain_re.search(chunk)
                    if m:
                        return m.group(1).lower()

            # Fallbacks: first email/first domain
            m = email_re.search(text)
            if m:
                return m.group(2).lower()
            m = domain_re.search(text)
            if m:
                return m.group(1).lower()
            return None

        sender_domain = extract_sender_domain_from_ocr(extracted_text)
        if sender_domain:
            domain_analysis_result['sender_domain'] = sender_domain

            def registrable_domain(name: str) -> str:
                if not name:
                    return name
                try:
                    if tldextract is not None:
                        ext = tldextract.extract(name)
                        reg = ".".join([p for p in [ext.domain, ext.suffix] if p])
                        return reg or name
                except Exception:
                    pass
                # Fallback heuristic: last two labels
                parts = name.split('.')
                return '.'.join(parts[-2:]) if len(parts) >= 2 else name

            whois_domain = registrable_domain(sender_domain)
            if whois_domain and whois_domain != sender_domain:
                domain_analysis_result['whois_domain'] = whois_domain

            def try_whois_lookup(domain: str):
                # Cache first
                cached = cache_get_domain(domain)
                if cached:
                    out = {"whois_available": cached.get("whois_available", False),
                           "whois_source": cached.get("whois_source"),
                           "whois_info": cached.get("whois_info"),
                           "creation_date": cached.get("creation_date"),
                           "updated_date": cached.get("updated_date")}
                    return out

                out = {"whois_available": False}
                # Try python-whois style (whois.whois)
                try:
                    import whois as whois_lib
                    if hasattr(whois_lib, 'whois'):
                        w = whois_lib.whois(domain)
                        out.update({
                            "whois_available": True,
                            "whois_source": "python-whois",
                            "whois_info": str(w),
                        })
                        creation = getattr(w, 'creation_date', None)
                        if isinstance(creation, list):
                            creation = creation[0]
                        updated = getattr(w, 'updated_date', None)
                        if isinstance(updated, list):
                            updated = updated[0]
                        out["creation_date"] = creation
                        out["updated_date"] = updated
                        cache_put_domain(domain, out)
                        return out
                    elif hasattr(whois_lib, 'query'):
                        w = whois_lib.query(domain)
                        out.update({
                            "whois_available": True,
                            "whois_source": "whois.query",
                            "whois_info": str(w),
                        })
                        creation = getattr(w, 'creation_date', None)
                        updated = getattr(w, 'updated_date', None)
                        out["creation_date"] = creation
                        out["updated_date"] = updated
                        cache_put_domain(domain, out)
                        return out
                except Exception as e:
                    out["whois_error"] = str(e)

                # Try legacy pythonwhois
                try:
                    import pythonwhois as pwhois
                    data = pwhois.get_whois(domain)
                    out.update({
                        "whois_available": True,
                        "whois_source": "pythonwhois",
                        "whois_info": str(data),
                    })
                    creation = None
                    for key in ("creation_date", "created"):
                        if key in data:
                            c = data[key]
                            if isinstance(c, list) and c:
                                creation = c[0]
                            else:
                                creation = c
                            break
                    # pythonwhois may expose updated/changed under different keys
                    updated = None
                    for key in ("updated_date", "changed", "updated"):
                        if key in data:
                            u = data[key]
                            if isinstance(u, list) and u:
                                updated = u[0]
                            else:
                                updated = u
                            break
                    out["creation_date"] = creation
                    out["updated_date"] = updated
                    cache_put_domain(domain, out)
                    return out
                except Exception as e2:
                    out["whois_error"] = out.get("whois_error") or str(e2)

                # RDAP fallback
                try:
                    # rdap.org is a public proxy to appropriate RDAP servers
                    # simple retry with backoff
                    resp = None
                    for delay in (0.3, 0.8, 1.5):
                        try:
                            resp = requests.get(f"https://rdap.org/domain/{domain}", timeout=8)
                            if resp.status_code == 200:
                                break
                            time.sleep(delay)
                        except Exception:
                            time.sleep(delay)
                    if resp.status_code == 200:
                        data = resp.json()
                        creation = None
                        # Prefer explicit events with registration and last changed
                        for ev in data.get("events", []) or []:
                            if ev.get("eventAction") in ("registration", "registered"):
                                dt = ev.get("eventDate")
                                if isinstance(dt, str):
                                    try:
                                        # Handle trailing Z
                                        dts = dt[:-1] + "+00:00" if dt.endswith("Z") else dt
                                        creation = datetime.fromisoformat(dts)
                                    except Exception:
                                        creation = None
                            if ev.get("eventAction") in ("last changed", "last update of RDAP database"):
                                dt = ev.get("eventDate")
                                if isinstance(dt, str):
                                    try:
                                        dts = dt[:-1] + "+00:00" if dt.endswith("Z") else dt
                                        updated = datetime.fromisoformat(dts)
                                    except Exception:
                                        updated = None
                        # Fallback: earliest eventDate
                        if creation is None:
                            dates = []
                            for ev in data.get("events", []) or []:
                                dt = ev.get("eventDate")
                                if isinstance(dt, str):
                                    try:
                                        dts = dt[:-1] + "+00:00" if dt.endswith("Z") else dt
                                        dates.append(datetime.fromisoformat(dts))
                                    except Exception:
                                        pass
                            if dates:
                                creation = min(dates)
                        if 'updated' not in locals():
                            # Try latest event as updated surrogate
                            dates = []
                            for ev in data.get("events", []) or []:
                                dt = ev.get("eventDate")
                                if isinstance(dt, str):
                                    try:
                                        dts = dt[:-1] + "+00:00" if dt.endswith("Z") else dt
                                        dates.append(datetime.fromisoformat(dts))
                                    except Exception:
                                        pass
                            updated = max(dates) if dates else None

                        out.update({
                            "whois_available": True,
                            "whois_source": "rdap",
                            "whois_info": json.dumps({k: data.get(k) for k in ("handle","ldhName","events","entities")}, default=str)[:4000],
                            "creation_date": creation,
                            "updated_date": updated,
                        })
                        cache_put_domain(domain, out)
                        return out
                    else:
                        out["whois_error"] = out.get("whois_error") or f"RDAP HTTP {resp.status_code}"
                except Exception as e3:
                    out["whois_error"] = out.get("whois_error") or str(e3)
                return out

            # Run WHOIS/RDAP on registrable domain
            wres = try_whois_lookup(whois_domain or sender_domain)
            # Merge diagnostic fields, excluding raw datetime objects
            for k, v in wres.items():
                if k in ("creation_date", "updated_date"):
                    continue
                try:
                    json.dumps(v)
                    domain_analysis_result[k] = v
                except TypeError:
                    domain_analysis_result[k] = str(v)
            creation_date = wres.get("creation_date")
            updated_date = wres.get("updated_date")
            # Store ISO strings for dashboard
            if isinstance(creation_date, datetime):
                domain_analysis_result['whois_registration_date'] = creation_date.isoformat()
            elif creation_date:
                domain_analysis_result['whois_registration_date'] = str(creation_date)
            if isinstance(updated_date, datetime):
                domain_analysis_result['whois_updated_date'] = updated_date.isoformat()
            elif updated_date:
                domain_analysis_result['whois_updated_date'] = str(updated_date)
            if creation_date:
                try:
                    if isinstance(creation_date, datetime):
                        recent = (datetime.now() - creation_date) < timedelta(days=30)
                    else:
                        # Best-effort parse if pythonwhois returns string
                        recent = False
                    domain_analysis_result['is_recently_created'] = bool(recent)
                    if recent:
                        verdict = "Malicious"
                except Exception:
                    pass
        else:
            domain_analysis_result['sender_domain_parse_error'] = "No valid domain found in OCR"


    except Exception as e:
        print(f"An error occurred during browser analysis: {e}")
    finally:
        driver.quit()
        return verdict, screenshot_path, domain_analysis_result, full_response

# --- Watchdog Event Handler ---
class EmailHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory and event.src_path.endswith(".eml"):
            self.process_email(event.src_path)

    def process_email(self, file_path):
        print(f"New .eml file detected: {os.path.basename(file_path)}")
        verdict, screenshot_path, domain_analysis_result, full_response = get_verdict_from_browser(file_path)
        print(f"  Final Verdict: {verdict}")
        save_to_db(file_path, verdict, screenshot_path, domain_analysis_result, full_response=full_response)
        self.move_file(file_path)

    def move_file(self, file_path):
        shutil.move(file_path, os.path.join(POST_DROPZONE_DIR, os.path.basename(file_path)))
        print(f"  Moved to: {POST_DROPZONE_DIR}")

# --- Initial File Processing ---
def process_existing_files(handler):
    print("Checking for existing files in dropzone...")
    for filename in os.listdir(DROPZONE_DIR):
        if filename.endswith(".eml"):
            file_path = os.path.join(DROPZONE_DIR, filename)
            handler.process_email(file_path)

# --- Main Execution ---
if __name__ == "__main__":
    setup_database()
    event_handler = EmailHandler()
    process_existing_files(event_handler)

    print("Starting file monitor...")
    print(f"Monitoring directory: {DROPZONE_DIR}")
    observer = Observer()
    observer.schedule(event_handler, DROPZONE_DIR, recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
    print("File monitor stopped.")
