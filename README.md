# 🛡️ Air-Gapped USB Gatekeeper

An interactive malware sanitization, USB monitoring, and audit dashboard built with **FastAPI**, **React**, **TypeScript**, and **SQLite**.

Designed to run offline on Windows kiosks with real USB drive auto-detection—and deployed live on the web with browser-based drag-and-drop file scanning and isolated per-user workspaces.

---

## 🌐 Live Demo

* **Frontend (Vercel):** [https://air-gapped-usb-gatekeeper-08.vercel.app](https://air-gapped-usb-gatekeeper-08.vercel.app)
* **Backend API (Render):** [https://air-gapped-usb-gatekeeper.onrender.com/docs](https://air-gapped-usb-gatekeeper.onrender.com/docs)

> *Note: The backend runs on Render's free tier, so the first request after inactivity may take ~50 seconds to wake up.*

---

## ✨ Features

* **Multi-User Authentication** — Register, log in, and log out with salted PBKDF2-HMAC password hashing (`hashlib`) and Bearer session tokens. Each user gets an isolated workspace with their own scan logs, quarantine actions, and CSV exports.
* **Offline File Sanitization Engine** — Checks files without external API calls:
  * **SHA-256** cryptographic hashing (with one-click copy in the UI)
  * **Double-extension detection** (e.g., `invoice.pdf.exe`)
  * **Blocked executable & script extensions** (`.exe`, `.bat`, `.ps1`, `.vbs`, `.js`, `.msi`, `.dll`, `.sh`, etc.)
  * **Magic-byte & header verification** (detects hidden `MZ` Windows executables and spoofed PDF/PNG/JPG/Office headers)
  * **EICAR** antivirus test signature detection
* **Drag-and-Drop Browser Scanning** — Upload and scan any file directly from the dashboard with real-time WebSocket updates and toast notifications.
* **Windows USB Drive Auto-Detection** — Polls for newly inserted removable drives on Windows (`ctypes`) and scans top-level files in read-only mode without altering the original USB drive. Automatically skipped on Linux cloud hosts.
* **Quarantine Management** — Inspect flagged files and **Release** them to `staging_safe/` or permanently **Delete** them.
* **Interactive Light-Mode UI** — Clean white dashboard with colorful filter tabs (**All Scans**, **Approved**, **Quarantined**, **Deleted**), live search across filenames/hashes/reasons, and **CSV audit report export**.

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Backend** | Python, FastAPI, Uvicorn, Watchdog, SQLite (`audit.db`) |
| **Frontend** | React, TypeScript, Vite, CSS |
| **Hosting** | Render (Backend API), Vercel (Frontend) |

---

## 📁 Project Structure

```text
air-gapped-usb-gatekeeper/
├── backend/
│ ├── main.py # FastAPI app, auth, REST/WebSocket API, Watchdog & USB monitor
│ ├── scanner.py # SQLite schema, SHA-256 hashing & offline threat checks
│ ├── usb_monitor.py # Windows removable drive polling (guarded for Linux)
│ └── requirements.txt # Python dependencies
├── frontend/
│ ├── src/
│ │ ├── App.tsx # Login/Signup, Drag-and-Drop scanner & interactive dashboard
│ │ └── App.css # Light-mode theme, colorful tabs & responsive styles
│ └── package.json
└── README.md
```

---

## 🚀 Run Locally

### 1. Clone the repository
```bash
git clone [https://github.com/himanshubuilds-code/air-gapped-usb-gatekeeper.git](https://github.com/himanshubuilds-code/air-gapped-usb-gatekeeper.git)
cd air-gapped-usb-gatekeeper
```

### 2. Start the Backend (FastAPI)
```bash
cd backend
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn main:app --reload
```
The API will be available at `http://127.0.0.1:8000` (interactive docs at `/docs`).

### 3. Start the Frontend (Vite + React)
Open a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open the local URL shown by Vite (usually `http://localhost:5173`). It automatically falls back to `http://127.0.0.1:8000` when `VITE_API_URL` is not set.

---

## 🌍 Environment Variables

| Service | Variable | Value |
| :--- | :--- | :--- |
| **Frontend (Vercel)** | `VITE_API_URL` | `https://air-gapped-usb-gatekeeper.onrender.com` |

---

## 📄 License

This project is open source and available for educational and defensive cybersecurity prototyping purposes.

