import { useEffect, useMemo, useRef, useState } from "react";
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

type TabKey = "ALL" | "APPROVED" | "QUARANTINED" | "DELETED";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const WS_URL = API_BASE.replace(/^http/, "ws") + "/ws/live";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [connected, setConnected] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [activeTab, setActiveTab] = useState<TabKey>("ALL");
  const [search, setSearch] = useState("");
  const [toast, setToast] = useState<{ text: string; type: "ok" | "warn" | "err" } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const showToast = (text: string, type: "ok" | "warn" | "err" = "ok") => {
    setToast({ text, type });
    setTimeout(() => setToast(null), 3200);
  };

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

  const uploadFile = async (file: File) => {
    setUploading(true);
    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await fetch(`${API_BASE}/api/scan/upload`, {
        method: "POST",
        body: formData,
      });
      if (res.ok) {
        const result: ScanLog = await res.json();
        loadLogs();
        if (result.status === "APPROVED") {
          showToast(`${file.name} passed all checks (APPROVED)`, "ok");
        } else {
          showToast(`${file.name} flagged & QUARANTINED`, "warn");
        }
      } else {
        showToast("Upload scan failed. Please try again.", "err");
      }
    } catch (err) {
      console.error("Upload error:", err);
      showToast("Network error while uploading file.", "err");
    } finally {
      setUploading(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) uploadFile(file);
    e.target.value = "";
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) uploadFile(file);
  };

  const handleExportCSV = () => {
    window.open(`${API_BASE}/api/export/csv`, "_blank");
    showToast("Downloading CSV audit report...", "ok");
  };

  const handleRelease = async (id?: number) => {
    if (!id) return;
    const res = await fetch(`${API_BASE}/api/quarantine/${id}/release`, {
      method: "POST",
    });
    if (res.ok) {
      const updated: ScanLog = await res.json();
      setLogs((prev) => prev.map((l) => (l.id === id ? updated : l)));
      showToast(`${updated.filename} released to staging_safe`, "ok");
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
      showToast(`${updated.filename} permanently deleted`, "warn");
    }
  };

  const copyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    showToast("SHA-256 hash copied to clipboard", "ok");
  };

  const counts = useMemo(() => {
    return {
      ALL: logs.length,
      APPROVED: logs.filter((l) => l.status === "APPROVED").length,
      QUARANTINED: logs.filter((l) => l.status === "QUARANTINED").length,
      DELETED: logs.filter((l) => l.status === "DELETED").length,
    };
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((log) => {
      const matchesTab = activeTab === "ALL" || log.status === activeTab;
      const matchesSearch =
        !q ||
        log.filename.toLowerCase().includes(q) ||
        log.sha256.toLowerCase().includes(q) ||
        log.reasons.toLowerCase().includes(q);
      return matchesTab && matchesSearch;
    });
  }, [logs, activeTab, search]);

  return (
    <div className="page">
      {toast && <div className={`toast toast-${toast.type}`}>{toast.text}</div>}

      <div className="container">
        <header className="header">
          <div>
            <div className="brand-row">
              <span className="brand-icon">🛡️</span>
              <h1>Air-Gapped USB Gatekeeper</h1>
            </div>
            <p className="subtitle">
              Interactive Malware Sanitization &amp; Audit Dashboard
            </p>
          </div>
          <div className="header-actions">
            <button className="export-btn" onClick={handleExportCSV}>
              ⬇ Export CSV Report
            </button>
            <span className={`badge ${connected ? "online" : "offline"}`}>
              {connected ? "● LIVE MONITOR" : "○ DISCONNECTED"}
            </span>
          </div>
        </header>

        {/* Interactive Drag & Drop Scan Zone */}
        <div
          className={`dropzone ${dragging ? "dropzone-active" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
        >
          <input
            ref={fileInputRef}
            type="file"
            style={{ display: "none" }}
            onChange={handleFileChange}
          />
          <div className="dropzone-icon">{uploading ? "⏳" : "📂"}</div>
          <div className="dropzone-text">
            <strong>
              {uploading
                ? "Scanning file for threats..."
                : "Drop a file here to scan, or click to browse"}
            </strong>
            <span>Runs offline SHA-256, double-extension, magic-byte &amp; signature checks</span>
          </div>
        </div>

        {/* Colorful Interactive Tabs / Stat Cards */}
        <section className="tabs-grid">
          <button
            className={`tab-card tab-all ${activeTab === "ALL" ? "active" : ""}`}
            onClick={() => setActiveTab("ALL")}
          >
            <span className="tab-label">All Scans</span>
            <span className="tab-value">{counts.ALL}</span>
          </button>

          <button
            className={`tab-card tab-approved ${activeTab === "APPROVED" ? "active" : ""}`}
            onClick={() => setActiveTab("APPROVED")}
          >
            <span className="tab-label">Approved</span>
            <span className="tab-value">{counts.APPROVED}</span>
          </button>

          <button
            className={`tab-card tab-quarantined ${activeTab === "QUARANTINED" ? "active" : ""}`}
            onClick={() => setActiveTab("QUARANTINED")}
          >
            <span className="tab-label">Quarantined</span>
            <span className="tab-value">{counts.QUARANTINED}</span>
          </button>

          <button
            className={`tab-card tab-deleted ${activeTab === "DELETED" ? "active" : ""}`}
            onClick={() => setActiveTab("DELETED")}
          >
            <span className="tab-label">Deleted</span>
            <span className="tab-value">{counts.DELETED}</span>
          </button>
        </section>

        {/* Table + Search */}
        <section className="table-section">
          <div className="table-toolbar">
            <h2>
              Audit Log Stream{" "}
              <span className="count-chip">{filteredLogs.length}</span>
            </h2>
            <input
              type="text"
              className="search-input"
              placeholder="Search filename, SHA-256, or reason..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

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
                {filteredLogs.map((log, idx) => (
                  <tr key={log.id ?? `${log.sha256}-${idx}`}>
                    <td className="mono time-cell">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="filename">{log.filename}</td>
                    <td className="mono">{formatBytes(log.size_bytes)}</td>
                    <td>
                      <button
                        className="hash-btn"
                        title="Click to copy full SHA-256"
                        onClick={() => copyHash(log.sha256)}
                      >
                        {log.sha256.slice(0, 12)}… 📋
                      </button>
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
                {filteredLogs.length === 0 && (
                  <tr>
                    <td colSpan={7} className="empty">
                      No matching scan logs. Try switching tabs, clearing your search, or dropping a file above.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}



