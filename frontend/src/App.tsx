import { useEffect, useRef, useState } from "react";
import "./App.css";

interface ScanLog {
  id?: number;
  timestamp: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  status: "APPROVED" | "QUARANTINED" | "DELETED";
  reasons: string;
}

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const WS_URL = API_BASE.replace(/^http/, "ws") + "/ws/live";

export default function App() {
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [connected, setConnected] = useState(false);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadLogs = () => {
    fetch(`${API_BASE}/api/logs`)
      .then((res) => res.json())
      .then((data: ScanLog[]) => setLogs(data))
      .catch((err) => console.error("Failed to fetch logs:", err));
  };

  useEffect(() => {
    loadLogs();

    const ws = new WebSocket(WS_URL);
    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onmessage = () => {
      loadLogs();
    };

    return () => ws.close();
  }, []);

  const handleUploadClick = () => {
    fileInputRef.current?.click();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploading(true);
    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await fetch(`${API_BASE}/api/scan/upload`, {
        method: "POST",
        body: formData,
      });
      if (res.ok) {
        loadLogs();
      } else {
        console.error("Upload scan failed:", res.statusText);
      }
    } catch (err) {
      console.error("Upload error:", err);
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  };

  const handleExportCSV = () => {
    window.open(`${API_BASE}/api/export/csv`, "_blank");
  };

  const handleRelease = async (id?: number) => {
    if (!id) return;
    const res = await fetch(`${API_BASE}/api/quarantine/${id}/release`, {
      method: "POST",
    });
    if (res.ok) {
      const updated: ScanLog = await res.json();
      setLogs((prev) => prev.map((l) => (l.id === id ? updated : l)));
    }
  };

  const handleDelete = async (id?: number) => {
    if (!id) return;
    const res = await fetch(`${API_BASE}/api/quarantine/${id}`, {
      method: "DELETE",
    });
    if (res.ok) {
      const updated: ScanLog = await res.json();
      setLogs((prev) => prev.map((l) => (l.id === id ? updated : l)));
    }
  };

  const total = logs.length;
  const approved = logs.filter((l) => l.status === "APPROVED").length;
  const quarantined = logs.filter((l) => l.status === "QUARANTINED").length;

  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>Air-Gapped USB Gatekeeper</h1>
          <p className="subtitle">Offline Malware Sanitization &amp; Audit Kiosk</p>
        </div>
        <div className="header-actions">
          <input
            ref={fileInputRef}
            type="file"
            style={{ display: "none" }}
            onChange={handleFileChange}
          />
          <button
            className="upload-btn"
            onClick={handleUploadClick}
            disabled={uploading}
          >
            {uploading ? "Scanning..." : "Upload & Scan File"}
          </button>
          <button className="export-btn" onClick={handleExportCSV}>
            Export CSV Report
          </button>
          <span className={`badge ${connected ? "online" : "offline"}`}>
            {connected ? "● LIVE MONITOR" : "○ DISCONNECTED"}
          </span>
        </div>
      </header>

      <section className="stats-grid">
        <div className="stat-card">
          <span className="stat-label">Total Scanned</span>
          <span className="stat-value">{total}</span>
        </div>
        <div className="stat-card approved-card">
          <span className="stat-label">Approved</span>
          <span className="stat-value">{approved}</span>
        </div>
        <div className="stat-card quarantined-card">
          <span className="stat-label">Quarantined</span>
          <span className="stat-value">{quarantined}</span>
        </div>
      </section>

      <section className="table-section">
        <h2>Audit Log Stream</h2>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Filename</th>
                <th>Size</th>
                <th>SHA-256</th>
                <th>Status</th>
                <th>Reasons</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log, idx) => (
                <tr key={log.id ?? `${log.sha256}-${idx}`}>
                  <td className="mono">
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="filename">{log.filename}</td>
                  <td>{log.size_bytes} B</td>
                  <td className="mono hash" title={log.sha256}>
                    {log.sha256.slice(0, 12)}…
                  </td>
                  <td>
                    <span
                      className={`status-pill ${log.status.toLowerCase()}`}
                    >
                      {log.status}
                    </span>
                  </td>
                  <td className="reasons">{log.reasons}</td>
                  <td className="actions-cell">
                    {log.status === "QUARANTINED" ? (
                      <div className="action-buttons">
                        <button
                          className="btn-release"
                          onClick={() => handleRelease(log.id)}
                        >
                          Release
                        </button>
                        <button
                          className="btn-delete"
                          onClick={() => handleDelete(log.id)}
                        >
                          Delete
                        </button>
                      </div>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                </tr>
              ))}
              {logs.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    No files scanned yet. Click <strong>Upload &amp; Scan File</strong> above to test a file.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

