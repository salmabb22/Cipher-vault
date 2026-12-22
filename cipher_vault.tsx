import React, { useState, useEffect } from "react";
import {
  Lock,
  Unlock,
  KeyRound,
  ShieldCheck,
  ShieldAlert,
  Copy,
  Check,
  RefreshCw,
  Trash2,
  Eye,
  EyeOff,
  FileCode2,
  Plus,
  Terminal,
} from "lucide-react";

// --- Web Crypto Utilities (AES-256-GCM + PBKDF2-SHA256) ---
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function deriveKey(password, salt) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 150000,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptPayload(plaintext, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);

  const ciphertextBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext)
  );

  // SHA-256 fingerprint of the ciphertext for tamper detection
  const hashBuffer = await crypto.subtle.digest("SHA-256", ciphertextBuffer);

  return {
    version: "CV-1.0",
    algo: "AES-256-GCM",
    kdf: "PBKDF2-SHA256 (150k)",
    salt: arrayBufferToBase64(salt.buffer),
    iv: arrayBufferToBase64(iv.buffer),
    ciphertext: arrayBufferToBase64(ciphertextBuffer),
    integrityHash: arrayBufferToBase64(hashBuffer).slice(0, 24),
    timestamp: new Date().toISOString(),
  };
}

async function decryptPayload(payload, password) {
  const salt = new Uint8Array(base64ToArrayBuffer(payload.salt));
  const iv = new Uint8Array(base64ToArrayBuffer(payload.iv));
  const ciphertext = base64ToArrayBuffer(payload.ciphertext);
  const key = await deriveKey(password, salt);

  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );

  return decoder.decode(decryptedBuffer);
}

const STORAGE_KEY = "salma_cipher_vault_entries_v1";

// Minimal face-free yellow banana SVG logo mark
const BananaMark = () => (
  <svg
    viewBox="0 0 36 36"
    fill="none"
    className="w-7 h-7 shrink-0 drop-shadow-[0_0_8px_rgba(250,204,21,0.35)]"
    aria-label="Logo"
  >
    <path
      d="M27.5 6.5C28.8 14.2 25.4 22.8 18.2 27.6C13.6 30.7 8.4 31.3 5 29.8C7.8 29.2 11.4 27.5 14.7 24.4C20.2 19.2 23.2 12.1 24.1 6.2L27.5 6.5Z"
      fill="#FACC15"
    />
    <path
      d="M24.2 6.2L25.4 3.4L27.8 4.1L27.4 6.6"
      stroke="#A16207"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export default function App() {
  const [mode, setMode] = useState("encrypt"); // "encrypt" | "decrypt"
  const [label, setLabel] = useState("");
  const [plaintext, setPlaintext] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);

  // Decrypt inputs
  const [rawJson, setRawJson] = useState("");
  const [decryptedOutput, setDecryptedOutput] = useState(null);

  // Status & UI state
  const [status, setStatus] = useState({ type: "idle", msg: "" });
  const [copiedId, setCopiedId] = useState(null);
  const [entries, setEntries] = useState([]);
  const [lastEnvelope, setLastEnvelope] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);

  // Load saved entries from localStorage on mount
  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) setEntries(JSON.parse(saved));
    } catch {
      // Ignore storage read errors
    }
  }, []);

  const saveEntries = (next) => {
    setEntries(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore quota errors
    }
  };

  // Generate 20-character CSPRNG passphrase
  const generateStrongPassphrase = () => {
    const chars =
      "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-";
    const arr = new Uint32Array(20);
    crypto.getRandomValues(arr);
    const pass = Array.from(arr, (n) => chars[n % chars.length]).join("");
    setPassphrase(pass);
    setShowPass(true);
    setStatus({
      type: "success",
      msg: "Generated 20-character CSPRNG passphrase.",
    });
  };

  const handleEncrypt = async (e) => {
    e.preventDefault();
    if (!plaintext.trim() || !passphrase) {
      setStatus({
        type: "error",
        msg: "Enter both a secret payload and a master passphrase.",
      });
      return;
    }

    setIsProcessing(true);
    try {
      const payload = await encryptPayload(plaintext, passphrase);
      const entry = {
        id: `VLT-${Math.random().toString(36).slice(2, 7).toUpperCase()}`,
        label: label.trim() || "Untitled Secret",
        ...payload,
      };
      setLastEnvelope(entry);
      saveEntries([entry, ...entries]);
      setPlaintext("");
      setLabel("");
      setStatus({
        type: "success",
        msg: `Sealed under ${entry.id} using AES-256-GCM.`,
      });
    } catch {
      setStatus({
        type: "error",
        msg: "Encryption failed in Web Crypto engine.",
      });
    } finally {
      setIsProcessing(false);
    }
  };

  const handleDecrypt = async (e) => {
    e.preventDefault();
    setDecryptedOutput(null);
    if (!rawJson.trim() || !passphrase) {
      setStatus({
        type: "error",
        msg: "Paste a vault JSON envelope and provide the passphrase.",
      });
      return;
    }

    setIsProcessing(true);
    try {
      const parsed = JSON.parse(rawJson);
      if (!parsed.salt || !parsed.iv || !parsed.ciphertext) {
        throw new Error("Missing salt, iv, or ciphertext fields.");
      }
      const result = await decryptPayload(parsed, passphrase);
      setDecryptedOutput(result);
      setStatus({
        type: "success",
        msg: "Integrity verified (GCM auth tag valid). Payload decrypted.",
      });
    } catch {
      setStatus({
        type: "error",
        msg: "Decryption denied: invalid passphrase or tampered ciphertext.",
      });
    } finally {
      setIsProcessing(false);
    }
  };

  const loadEntryToDecrypt = (entry) => {
    setMode("decrypt");
    setRawJson(JSON.stringify(entry, null, 2));
    setDecryptedOutput(null);
    setStatus({
      type: "idle",
      msg: `Loaded ${entry.id}. Enter its passphrase to unlock.`,
    });
  };

  const copyText = (text, id) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const deleteEntry = (id) => {
    saveEntries(entries.filter((item) => item.id !== id));
    if (lastEnvelope?.id === id) setLastEnvelope(null);
  };

  return (
    <div className="min-h-screen bg-[#07090F] text-slate-100 font-sans selection:bg-blue-500/30 selection:text-blue-200 px-4 py-8 md:py-12 relative overflow-x-hidden">
      {/* Subtle Blue Blueprint Grid Overlay */}
      <div
        className="pointer-events-none fixed inset-0 opacity-[0.07]"
        style={{
          backgroundImage:
            "linear-gradient(to right, #3b82f6 1px, transparent 1px), linear-gradient(to bottom, #3b82f6 1px, transparent 1px)",
          backgroundSize: "48px 48px",
        }}
      />

      {/* Ambient Glow */}
      <div className="pointer-events-none fixed -top-40 left-1/2 -translate-x-1/2 w-[680px] h-[360px] rounded-full bg-blue-600/10 blur-[120px]" />

      <div className="relative z-10 max-w-6xl mx-auto space-y-6">
        {/* Top Dossier Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border border-white/10 bg-[#0C101A]/90 backdrop-blur-md rounded-2xl px-5 py-4 shadow-xl shadow-black/40">
          <div className="flex items-center gap-3.5">
            <BananaMark />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] tracking-[0.22em] text-yellow-400 uppercase font-semibold">
                  DOSSIER // 22
                </span>
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse shadow-[0_0_8px_#34d399]" />
              </div>
              <h1 className="text-xl md:text-2xl font-semibold tracking-tight text-white">
                Cipher Vault
              </h1>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="px-2.5 py-1 rounded-full border border-blue-500/30 bg-blue-500/10 text-blue-300">
              AES-256-GCM
            </span>
            <span className="px-2.5 py-1 rounded-full border border-white/10 bg-white/5 text-slate-300">
              PBKDF2 · 150k
            </span>
            <span className="px-2.5 py-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
              ZERO-KNOWLEDGE
            </span>
          </div>
        </header>

        {/* Main Workspace Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Panel: Interactive Crypto Console */}
          <section className="lg:col-span-7 border border-white/10 bg-[#0C101A]/90 backdrop-blur-md rounded-2xl p-5 sm:p-6 space-y-5 shadow-2xl shadow-blue-950/20">
            {/* Mode Switch */}
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="inline-flex p-1 rounded-xl bg-black/50 border border-white/10">
                <button
                  type="button"
                  onClick={() => {
                    setMode("encrypt");
                    setStatus({ type: "idle", msg: "" });
                  }}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition cursor-pointer ${
                    mode === "encrypt"
                      ? "bg-blue-600 text-white shadow-md shadow-blue-600/30"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  <Lock className="w-4 h-4" />
                  Seal Secret
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("decrypt");
                    setStatus({ type: "idle", msg: "" });
                  }}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition cursor-pointer ${
                    mode === "decrypt"
                      ? "bg-blue-600 text-white shadow-md shadow-blue-600/30"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  <Unlock className="w-4 h-4" />
                  Unlock Envelope
                </button>
              </div>

              <span className="flex items-center gap-1.5 text-xs font-mono text-slate-400">
                <Terminal className="w-3.5 h-3.5 text-blue-400" />
                LOCAL WEB CRYPTO API
              </span>
            </div>

            {/* Shared Master Passphrase Bar */}
            <div className="space-y-2">
              <label className="flex items-center justify-between text-xs font-mono uppercase tracking-wider text-slate-400">
                <span>Master Passphrase</span>
                <button
                  type="button"
                  onClick={generateStrongPassphrase}
                  className="inline-flex items-center gap-1.5 text-blue-400 hover:text-blue-300 transition cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  Generate Strong
                </button>
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type={showPass ? "text" : "password"}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Enter key used to derive AES-256 key..."
                  className="w-full pl-10 pr-11 py-3 rounded-xl bg-black/50 border border-white/10 focus:border-blue-500 focus:outline-none font-mono text-sm text-white placeholder:text-slate-600 transition"
                />
                <button
                  type="button"
                  onClick={() => setShowPass(!showPass)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white p-1 cursor-pointer"
                  aria-label="Toggle passphrase visibility"
                >
                  {showPass ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>

            {/* Encrypt / Decrypt Forms */}
            {mode === "encrypt" ? (
              <form onSubmit={handleEncrypt} className="space-y-4">
                <div className="space-y-2">
                  <label className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Entry Label
                  </label>
                  <input
                    type="text"
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    placeholder="e.g., API Signing Key, Recovery Phrase, Note"
                    className="w-full px-4 py-2.5 rounded-xl bg-black/50 border border-white/10 focus:border-blue-500 focus:outline-none text-sm text-white placeholder:text-slate-600 transition"
                  />
                </div>

                <div className="space-y-2">
                  <label className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Plaintext Secret
                  </label>
                  <textarea
                    rows={5}
                    value={plaintext}
                    onChange={(e) => setPlaintext(e.target.value)}
                    placeholder="Paste sensitive text, tokens, or credentials to seal inside the vault..."
                    className="w-full px-4 py-3 rounded-xl bg-black/50 border border-white/10 focus:border-blue-500 focus:outline-none font-mono text-sm text-white placeholder:text-slate-600 resize-none transition"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isProcessing}
                  className="w-full py-3 rounded-xl bg-blue-600 hover:bg-blue-500 active:scale-[0.99] disabled:opacity-60 transition font-medium text-sm flex items-center justify-center gap-2 shadow-lg shadow-blue-600/20 cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  {isProcessing ? "Encrypting..." : "Encrypt & Store in Vault"}
                </button>
              </form>
            ) : (
              <form onSubmit={handleDecrypt} className="space-y-4">
                <div className="space-y-2">
                  <label className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Encrypted Envelope (JSON)
                  </label>
                  <textarea
                    rows={6}
                    value={rawJson}
                    onChange={(e) => setRawJson(e.target.value)}
                    placeholder='{"salt":"...","iv":"...","ciphertext":"..."}'
                    className="w-full px-4 py-3 rounded-xl bg-black/50 border border-white/10 focus:border-blue-500 focus:outline-none font-mono text-xs text-blue-200 placeholder:text-slate-600 resize-none transition"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isProcessing}
                  className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.99] disabled:opacity-60 transition font-medium text-sm flex items-center justify-center gap-2 shadow-lg shadow-emerald-600/20 cursor-pointer"
                >
                  <Unlock className="w-4 h-4" />
                  {isProcessing ? "Verifying..." : "Verify Tag & Decrypt"}
                </button>

                {decryptedOutput !== null && (
                  <div className="p-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-mono uppercase tracking-wider text-emerald-300">
                        Decrypted Plaintext
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText(decryptedOutput, "decrypted")}
                        className="inline-flex items-center gap-1 text-xs font-mono text-emerald-200 hover:text-white cursor-pointer"
                      >
                        {copiedId === "decrypted" ? (
                          <>
                            <Check className="w-3.5 h-3.5" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-mono text-sm text-white">
                      {decryptedOutput}
                    </pre>
                  </div>
                )}
              </form>
            )}

            {/* Status Banner */}
            {status.type !== "idle" && (
              <div
                className={`flex items-start gap-2.5 p-3.5 rounded-xl border text-xs font-mono ${
                  status.type === "success"
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                }`}
              >
                {status.type === "success" ? (
                  <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
                ) : (
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                )}
                <span>{status.msg}</span>
              </div>
            )}

            {/* Latest Output Envelope */}
            {mode === "encrypt" && lastEnvelope && (
              <div className="p-4 rounded-xl border border-white/10 bg-black/40 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-blue-300 flex items-center gap-1.5">
                    <FileCode2 className="w-3.5 h-3.5" />
                    SEALED ENVELOPE · {lastEnvelope.id}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      copyText(JSON.stringify(lastEnvelope, null, 2), "env")
                    }
                    className="inline-flex items-center gap-1 text-xs font-mono text-slate-300 hover:text-white cursor-pointer"
                  >
                    {copiedId === "env" ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied JSON
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" /> Copy JSON
                      </>
                    )}
                  </button>
                </div>
                <pre className="text-[11px] font-mono text-slate-400 overflow-x-auto max-h-40">
                  {JSON.stringify(lastEnvelope, null, 2)}
                </pre>
              </div>
            )}
          </section>

          {/* Right Panel: Local Vault Dossiers */}
          <aside className="lg:col-span-5 border border-white/10 bg-[#0C101A]/90 backdrop-blur-md rounded-2xl p-5 sm:p-6 flex flex-col justify-between gap-4 shadow-2xl shadow-blue-950/20">
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-mono uppercase tracking-widest text-slate-300 flex items-center gap-2">
                  <span>Local Vault</span>
                  <span className="px-2 py-0.5 rounded-full bg-blue-500/15 border border-blue-500/30 text-blue-300 text-xs">
                    {entries.length}
                  </span>
                </h2>
                <span className="text-[11px] font-mono text-slate-500">
                  localStorage
                </span>
              </div>

              {entries.length === 0 ? (
                <div className="border border-dashed border-white/10 rounded-xl p-8 text-center space-y-2 bg-black/20">
                  <Lock className="w-6 h-6 text-slate-600 mx-auto" />
                  <p className="text-sm text-slate-400">
                    No sealed entries yet.
                  </p>
                  <p className="text-xs text-slate-600 font-mono">
                    Encrypt a secret to generate a portable AES-256-GCM envelope.
                  </p>
                </div>
              ) : (
                <div className="space-y-3 max-h-[520px] overflow-y-auto pr-1">
                  {entries.map((entry) => (
                    <div
                      key={entry.id}
                      className="p-4 rounded-xl border border-white/10 bg-black/40 hover:border-blue-500/40 transition space-y-2.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-mono text-[11px] text-yellow-400/90">
                            {entry.id}
                          </div>
                          <div className="font-medium text-sm text-white truncate">
                            {entry.label}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => deleteEntry(entry.id)}
                          className="text-slate-500 hover:text-rose-400 transition p-1 cursor-pointer"
                          aria-label="Delete entry"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>

                      <div className="text-[11px] font-mono text-slate-500 truncate">
                        SHA-256: {entry.integrityHash}...
                      </div>

                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => loadEntryToDecrypt(entry)}
                          className="flex-1 py-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 hover:bg-blue-500/20 text-blue-300 text-xs font-mono transition cursor-pointer"
                        >
                          Load &amp; Unlock
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            copyText(JSON.stringify(entry, null, 2), entry.id)
                          }
                          className="px-3 py-1.5 rounded-lg border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-mono transition cursor-pointer"
                        >
                          {copiedId === entry.id ? "Copied" : "JSON"}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-white/10 pt-3 text-[11px] font-mono text-slate-500 flex items-center justify-between">
              <span>Salma Benlemlih Banane</span>
              <span>Client-Side Only</span>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}