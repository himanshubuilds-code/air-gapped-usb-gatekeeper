# 🛡️ Air-Gapped USB & Malware Gatekeeper (Anti-APT Kiosk)

An offline-capable defensive cybersecurity prototype built with **Python (FastAPI)**, **React + TypeScript (Vite)**, **Watchdog**, and a hybrid **SQLite / Neon PostgreSQL** database. It monitors incoming files, verifies file signatures (magic bytes), catches spoofed/double-extension threats, isolates suspicious files into a quarantine vault, and provides safe hex/ASCII inspection with audit log exports.

---

## ⚠️ Important: Offline & Local Windows Requirement

> **🔌 Offline mode and physical USB auto-detection ONLY work when you run this program locally on Windows.**
>
> * **💻 Local Windows Setup (`localhost:5173` + `127.0.0.1:8000`):** To run the program **offline** and test automatic physical USB drive detection and recursive scanning, you must run both the backend and frontend locally on your Windows machine.
> * **🌐 Open / Live Web Link (Vercel + Render):** The hosted website runs on a remote Linux cloud server (Render) over the internet. It **does not** run offline and has no physical access to the USB ports on your laptop—opening the live link supports **manual drag-and-drop file uploads**, persistent user accounts, scan history, quarantine management, and CSV audit exports, but **will not** work offline or automatically detect/scan plugged-in USB drives.

---

## ✨ Key Features

- **🔌 Offline Operation & Physical USB Auto-Detection (Local Windows Only):** Runs completely offline using local SQLite when `DATABASE_URL` is unset, automatically detects newly inserted removable drives (e.g., `E:\`), and recursively scans files (including subfolders) in read-only mode while skipping Windows system folders (`System Volume Information`, `$RECYCLE.BIN`).
- **🔍 Magic-Byte & Threat Screening:** Flags spoofed extensions (e.g., a text file renamed to `.pdf` without `%PDF-` header bytes), double extensions (e.g., `.pdf.exe`), blocked executable/script extensions, and known test signatures (EICAR).
- **🔒 Quarantine Vault & Safe Inspection:** Isolates flagged files and lets users search quarantined records, inspect the first 256 bytes via safe **Hex + ASCII previews** (without executing the file), release safe files to `staging_safe/`, or permanently delete them.
- **👤 Persistent Accounts & Scan History:** Preserves exact user-entered username capitalization (with case-insensitive login/duplicate checks) and stores user accounts, sessions, and scan logs persistently across logouts and redeployments using **Neon PostgreSQL** in production and **SQLite** locally.
- **📊 Live WebSocket Feed & Audit Exports:** Streams real-time scan results to the dashboard and exports user-scoped + hardware USB scan logs to CSV.

---

## 🧰 Tech Stack

- **⚙️ Backend:** Python, FastAPI, Uvicorn, Watchdog, `python-multipart`
- **🎨 Frontend:** React, TypeScript, Vite, CSS
- **🗄️ Database:** SQLite (local offline development) / Neon PostgreSQL (production via `DATABASE_URL`)
- **☁️ Deployment:** Vercel (frontend) & Render (backend)

---

## 🚀 How to Run Locally on Windows (Required for Offline Mode & USB Testing)

### 1️⃣ Start the Backend (Windows)

Open a terminal in the project root, navigate into `backend`, activate your virtual environment, install dependencies (including `python-multipart` for file uploads), and start FastAPI:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install python-multipart
uvicorn main:app --reload
```

You should see:
```text
[USB MONITOR] Started. Currently connected removable drives: set()
INFO: Application startup complete.
```

*(Note: Keep the terminal inside `backend/`, otherwise Uvicorn will report `Could not import module "main"`.)*

### 2️⃣ Start the Frontend

Open a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser.

### 3️⃣ Test Physical USB Auto-Detection

1. Make sure both `http://127.0.0.1:8000` (backend) and `http://localhost:5173` (frontend) are running.
2. **Unplug** your USB drive if it was already connected before starting Uvicorn, wait 2–3 seconds, and **plug it back in**.
3. Watch the backend terminal—it will log:
   ```text
   [USB MONITOR] New USB drive detected: E:\
   [USB MONITOR] Starting scan on E:\...
   [USB MONITOR] Finished scanning E:\. Total files scanned: <N>
   ```
4. Refresh **`http://localhost:5173`** (or watch the live feed) to view the scanned USB files, stats, and any quarantined items.

---

## 🧪 Safe Quarantine Test (Windows Defender Friendly)

To test the quarantine engine without triggering Windows Defender:

1. Open **Notepad** and type any harmless text (e.g., `This is a fake PDF test`).
2. Click **File → Save As**, change **Save as type** to **`All Files (*.*)`**, and save it as **`invoice.pdf`**.
3. Upload `invoice.pdf` on the dashboard (or place it on your test USB drive).
4. The scanner will flag it as **`QUARANTINED`** with reason **`File signature mismatch for .pdf`** because the file does not start with `%PDF-` magic bytes.

---

## 🔑 Environment Variables

- **`DATABASE_URL`** *(optional locally, required on Render)*: Set to your Neon PostgreSQL connection string for persistent cloud storage. When unset locally, the backend defaults to SQLite for offline operation.
- **`VITE_API_URL`** *(frontend)*: Points to `http://127.0.0.1:8000` for local offline/USB testing or your Render backend URL for the hosted Vercel deployment.

---

## 📡 API Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/auth/register` | 📝 Register a new account (preserves username capitalization) |
| `POST` | `/api/auth/login` | 🔐 Log in (case-insensitive username lookup) |
| `POST` | `/api/auth/logout` | 🚪 Invalidate the current session token |
| `GET` | `/api/auth/me` | 👤 Get the current authenticated user |
| `GET` | `/api/logs` | 📋 Fetch user scans and hardware USB scans (`user_id IS NULL`) |
| `GET` | `/api/stats` | 📊 Fetch total, approved, and quarantined counts |
| `POST` | `/api/scan/upload` | 📤 Manually upload and scan a file |
| `GET` | `/api/quarantine?q=` | 🔎 List and search quarantined files |
| `GET` | `/api/quarantine/{log_id}/inspect` | 🧬 Safely preview the first 256 bytes (Hex + ASCII) |
| `POST` | `/api/quarantine/{log_id}/release` | ✅ Release a quarantined file to `staging_safe/` |
| `DELETE` | `/api/quarantine/{log_id}` | 🗑️ Permanently delete a quarantined file |
| `GET` | `/api/export/csv?token=` | 📥 Export scan audit logs as CSV |
| `WS` | `/ws/live` | ⚡ Real-time WebSocket stream for scan events |

