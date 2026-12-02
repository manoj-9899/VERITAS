import {
  CheckCircle2,
  Download,
  FileLock2,
  FileUp,
  Lock,
  RefreshCw,
  Search,
  Send,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import {
  getDistributionPackageUrl,
  getDocumentDetails,
  listDocuments,
  listRecipients,
  uploadAndDistributeDocument,
} from "../../api/adminApi.js";
import { formatBytes, validateSelectedPdfFile } from "../../api/investigationsApi.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { CopyableHash } from "../../components/investigations/CopyableHash.jsx";
import { ExpandableDetails } from "../../components/ui/ExpandableDetails.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";
import { useToast } from "../../components/ui/ToastProvider.jsx";

/**
 * Administrator Document Encryption & Package Distribution Page.
 * Encrypts each uploaded PDF once with AES-256-GCM and seals per-recipient ML-KEM-768 envelopes.
 */
export function DocumentsPage() {
  const { pushToast } = useToast();
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [fileError, setFileError] = useState(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [selectedRecipients, setSelectedRecipients] = useState([]);
  const [uploadError, setUploadError] = useState(null);
  const [isUploading, setIsUploading] = useState(false);

  const [activeRecipients, setActiveRecipients] = useState({
    loading: true,
    error: null,
    items: [],
  });

  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [page, setPage] = useState(1);
  const [docsState, setDocsState] = useState({ loading: true, error: null, data: null });

  const [selectedDocId, setSelectedDocId] = useState(null);
  const [detailState, setDetailState] = useState({ loading: false, error: null, data: null });

  const loadActiveRecipients = useCallback(async () => {
    setActiveRecipients((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await listRecipients({ page: 1, pageSize: 100, status: "active" });
      const eligible = (res.items || []).filter((r) => r.eligible_for_distribution);
      setActiveRecipients({ loading: false, error: null, items: eligible });
    } catch (err) {
      setActiveRecipients({
        loading: false,
        error: err?.message || "Unable to fetch eligible recipients.",
        items: [],
      });
    }
  }, []);

  const loadDocuments = useCallback(async () => {
    setDocsState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const data = await listDocuments({ page, pageSize: 10, search: appliedSearch });
      setDocsState({ loading: false, error: null, data });
    } catch (err) {
      setDocsState({
        loading: false,
        error: err?.message || "Unable to load encrypted document registry.",
        data: null,
      });
    }
  }, [page, appliedSearch]);

  const inspectDocument = useCallback(async (docId) => {
    setSelectedDocId(docId);
    setDetailState({ loading: true, error: null, data: null });
    try {
      const data = await getDocumentDetails(docId);
      setDetailState({ loading: false, error: null, data });
    } catch (err) {
      setDetailState({
        loading: false,
        error: err?.message || "Failed to fetch document details.",
        data: null,
      });
    }
  }, []);

  useEffect(() => {
    loadActiveRecipients();
    loadDocuments();
  }, [loadActiveRecipients, loadDocuments]);

  const handleFilePick = (file) => {
    setUploadError(null);
    if (!file) {
      setSelectedFile(null);
      setFileError(null);
      return;
    }
    const check = validateSelectedPdfFile(file);
    if (!check.valid) {
      setSelectedFile(null);
      setFileError(check.error);
      if (fileInputRef.current) fileInputRef.current.value = "";
      return;
    }
    setFileError(null);
    setSelectedFile(file);
    if (!title.trim()) {
      setTitle(file.name.replace(/\.pdf$/i, ""));
    }
  };

  const toggleRecipient = (id) => {
    setSelectedRecipients((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleUploadSubmit = async (event) => {
    event.preventDefault();
    setUploadError(null);
    const check = validateSelectedPdfFile(selectedFile);
    if (!check.valid) {
      setFileError(check.error);
      return;
    }
    if (!title.trim()) {
      setUploadError("Please enter a document title.");
      return;
    }
    if (selectedRecipients.length === 0) {
      setUploadError("Select at least one active recipient to seal ML-KEM-768 envelopes.");
      return;
    }

    setIsUploading(true);
    try {
      const created = await uploadAndDistributeDocument({
        file: selectedFile,
        title,
        description,
        recipientIds: selectedRecipients,
      });
      pushToast({
        title: "Encrypted & Envelopes Sealed",
        message: `${created.title} encrypted once (AES-256-GCM) with ${created.distribution_count} recipient envelope(s).`,
        tone: "success",
      });
      setSelectedFile(null);
      setTitle("");
      setDescription("");
      setSelectedRecipients([]);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await loadDocuments();
      setSelectedDocId(created.id);
      setDetailState({ loading: false, error: null, data: created });
    } catch (err) {
      setUploadError(err?.message || "Document encryption and distribution failed.");
    } finally {
      setIsUploading(false);
    }
  };

  const docs = docsState.data?.items || [];
  const totalPages = Math.max(1, docsState.data?.total_pages || 1);

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane", to: "/" }, { label: "Documents" }]}
        title="Encrypted Document Vault & Upload"
        description="Upload a confidential PDF to encrypt it once with AES-256-GCM and issue independent ML-KEM-768 key envelopes per authorized recipient. Plaintext is discarded immediately."
        actions={
          <button
            type="button"
            onClick={() => {
              loadActiveRecipients();
              loadDocuments();
            }}
            className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 text-sky-400 ${docsState.loading ? "animate-spin" : ""}`}
            />
            <span>Refresh Vault</span>
          </button>
        }
      />

      {/* Upload & Encrypt Workflow */}
      <Panel
        title="Upload, Encrypt & Seal Envelopes"
        subtitle="POST /api/documents · Zero plaintext retained on disk"
        icon={FileLock2}
        headingId="upload-encrypt-heading"
      >
        <form onSubmit={handleUploadSubmit} className="space-y-5">
          {uploadError && <ErrorBanner title="Upload failed" message={uploadError} />}
          {fileError && <ErrorBanner title="Invalid PDF" message={fileError} />}

          <div className="grid gap-5 lg:grid-cols-2">
            {/* Left column: PDF + metadata */}
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="doc-pdf-upload"
                  className="block text-xs font-medium text-slate-300"
                >
                  Source PDF Document <span className="text-rose-400">*</span>
                </label>
                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-dashed border-[#2b3b57] bg-[#060911] p-4">
                  <div className="min-w-0 flex-1">
                    {selectedFile ? (
                      <div className="flex items-center gap-2 text-xs">
                        <CheckCircle2 aria-hidden="true" className="h-4 w-4 shrink-0 text-emerald-400" />
                        <span className="truncate font-mono text-slate-100">{selectedFile.name}</span>
                        <span className="font-mono text-[#93a3ba]">
                          ({formatBytes(selectedFile.size)})
                        </span>
                      </div>
                    ) : (
                      <p className="text-xs text-[#93a3ba]">
                        Choose a PDF up to 25 MiB to seal under AES-256-GCM.
                      </p>
                    )}
                  </div>
                  <label className="vt-action-btn inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-1.5 text-xs font-medium text-sky-300 hover:border-sky-500/40">
                    <FileUp aria-hidden="true" className="h-3.5 w-3.5" />
                    <span>{selectedFile ? "Replace PDF" : "Select PDF"}</span>
                    <input
                      id="doc-pdf-upload"
                      ref={fileInputRef}
                      type="file"
                      accept=".pdf,application/pdf"
                      onChange={(e) => handleFilePick(e.target.files?.[0] || null)}
                      className="sr-only"
                    />
                  </label>
                </div>
              </div>

              <div>
                <label htmlFor="doc-title" className="block text-xs font-medium text-slate-300">
                  Document Title <span className="text-rose-400">*</span>
                </label>
                <input
                  id="doc-title"
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Q4 Security Architecture Dossier"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="doc-desc" className="block text-xs font-medium text-slate-300">
                  Distribution Notes (optional)
                </label>
                <input
                  id="doc-desc"
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Authorized board review release"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>
            </div>

            {/* Right column: Eligible Recipients multi-select */}
            <div className="flex flex-col">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-300">
                  Authorized Active Recipients ({selectedRecipients.length} selected){" "}
                  <span className="text-rose-400">*</span>
                </span>
                {activeRecipients.items.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedRecipients(
                        selectedRecipients.length === activeRecipients.items.length
                          ? []
                          : activeRecipients.items.map((r) => r.id)
                      )
                    }
                    className="text-[11px] font-medium text-sky-400 hover:text-sky-300"
                  >
                    {selectedRecipients.length === activeRecipients.items.length
                      ? "Clear All"
                      : "Select All Active"}
                  </button>
                )}
              </div>

              <div className="mt-1.5 flex-1 rounded-lg border border-[#1c2638] bg-[#060911] p-3">
                {activeRecipients.loading ? (
                  <p className="py-6 text-center text-xs text-[#93a3ba]">Loading recipients...</p>
                ) : activeRecipients.error ? (
                  <ErrorBanner title="Recipient query failed" message={activeRecipients.error} />
                ) : activeRecipients.items.length === 0 ? (
                  <div className="py-5 text-center text-xs">
                    <p className="text-[#93a3ba]">No active eligible recipients found.</p>
                    <Link
                      to="/recipients"
                      className="mt-2 inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
                    >
                      <Users aria-hidden="true" className="h-3.5 w-3.5" />
                      <span>Register a recipient first</span>
                    </Link>
                  </div>
                ) : (
                  <ul className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
                    {activeRecipients.items.map((rec) => {
                      const checked = selectedRecipients.includes(rec.id);
                      return (
                        <li key={rec.id}>
                          <label
                            className={`flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs transition-colors ${
                              checked
                                ? "border-sky-500/45 bg-sky-500/10 text-slate-100"
                                : "border-[#1c2638] bg-[#0b101b] text-slate-300 hover:border-[#2b3b57]"
                            }`}
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleRecipient(rec.id)}
                                className="h-3.5 w-3.5 accent-sky-400"
                              />
                              <span className="truncate font-medium">{rec.full_name}</span>
                            </div>
                            <span className="shrink-0 font-mono text-[11px] text-sky-300">
                              {rec.recipient_code}
                            </span>
                          </label>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1c2638] pt-4">
            <p className="flex items-center gap-1.5 text-xs text-[#93a3ba]">
              <Lock aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
              <span>Single AES-256-GCM encryption shared; distinct ML-KEM-768 envelope per selected recipient.</span>
            </p>
            <button
              type="submit"
              disabled={isUploading}
              className="vt-action-btn inline-flex items-center gap-2 rounded-md border border-sky-500/40 bg-[#0284c7] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              <Send aria-hidden="true" className="h-3.5 w-3.5" />
              <span>{isUploading ? "Encrypting & Sealing..." : "Encrypt & Seal Packages"}</span>
            </button>
          </div>
        </form>
      </Panel>

      {/* Document Registry + Cryptographic Inspector */}
      <div className="grid gap-6 xl:grid-cols-[1.35fr_1fr]">
        <Panel
          title="Encrypted Document Registry"
          subtitle={
            docsState.data
              ? `${docsState.data.total} protected document(s)`
              : "Querying encrypted storage..."
          }
          icon={FileLock2}
          headingId="doc-registry-heading"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setAppliedSearch(searchInput);
            }}
            className="mb-4 flex flex-wrap gap-2.5"
          >
            <div className="relative min-w-[14rem] flex-1">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#93a3ba]"
              />
              <label htmlFor="doc-search" className="sr-only">
                Search documents
              </label>
              <input
                id="doc-search"
                type="search"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search title or filename..."
                className="w-full rounded-md border border-[#26344b] bg-[#060911] py-2 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500"
              />
            </div>
            <button
              type="submit"
              className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40"
            >
              Search
            </button>
          </form>

          {docsState.loading ? (
            <LoadingState label="Loading encrypted documents..." />
          ) : docsState.error ? (
            <ErrorBanner title="Document list unavailable" message={docsState.error} onRetry={loadDocuments} />
          ) : docs.length === 0 ? (
            <EmptyState
              icon={FileLock2}
              title="No Encrypted Documents Yet"
              description="Upload a PDF above to seal it with AES-256-GCM and issue per-recipient ML-KEM-768 packages."
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      <th className="py-2.5 pr-3 font-semibold">Document</th>
                      <th className="py-2.5 pr-3 font-semibold">Size</th>
                      <th className="py-2.5 pr-3 font-semibold">Envelopes</th>
                      <th className="py-2.5 text-right font-semibold">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2638]">
                    {docs.map((doc) => (
                      <tr
                        key={doc.id}
                        className={`transition-colors hover:bg-[#101726]/70 ${
                          selectedDocId === doc.id ? "bg-sky-500/5" : ""
                        }`}
                      >
                        <td className="py-3 pr-3">
                          <p className="font-semibold text-[#eef2f7]">{doc.title}</p>
                          <p className="mt-0.5 font-mono text-[11px] text-[#93a3ba]">
                            {doc.original_filename}
                          </p>
                        </td>
                        <td className="py-3 pr-3 font-mono text-[11px] text-slate-300 tabular-nums">
                          {formatBytes(doc.file_size_bytes)}
                        </td>
                        <td className="py-3 pr-3">
                          <StatusBadge variant="active" label={`${doc.distribution_count} sealed`} />
                        </td>
                        <td className="py-3 text-right">
                          <button
                            type="button"
                            onClick={() => inspectDocument(doc.id)}
                            className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-sky-500/40"
                          >
                            Packages
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {totalPages > 1 && (
                <div className="mt-4 flex items-center justify-between border-t border-[#1c2638] pt-3 text-xs text-[#93a3ba]">
                  <span className="tabular-nums">
                    Page {page} of {totalPages}
                  </span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      className="rounded-md border border-[#26344b] bg-[#101726] px-3 py-1 disabled:opacity-40"
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={page >= totalPages}
                      onClick={() => setPage((p) => p + 1)}
                      className="rounded-md border border-[#26344b] bg-[#101726] px-3 py-1 disabled:opacity-40"
                    >
                      Next
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </Panel>

        {/* Distribution Packages & Digests */}
        <Panel
          title="Sealed Recipient Packages"
          subtitle="Download offline .zip bundles for Desktop decryption"
          icon={Download}
          headingId="doc-detail-heading"
        >
          {!selectedDocId ? (
            <EmptyState
              icon={Download}
              title="Select a Document"
              description="Click 'Packages' on any encrypted document to inspect SHA-256 hashes and download recipient-specific .zip archives."
            />
          ) : detailState.loading ? (
            <LoadingState label="Loading document packages..." />
          ) : detailState.error ? (
            <ErrorBanner title="Failed to load document" message={detailState.error} />
          ) : detailState.data ? (
            <div className="space-y-4">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-semibold text-[#eef2f7]">
                    {detailState.data.title}
                  </p>
                  <StatusBadge variant="verified" label={detailState.data.encryption_algorithm} />
                </div>
                <p className="mt-1 font-mono text-[11px] text-[#93a3ba]">
                  ID: {detailState.data.id}
                </p>
              </div>

              <ExpandableDetails title="Cryptographic Ciphertext & Plaintext Digests">
                <div className="space-y-2.5 text-xs">
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      Original Plaintext SHA-256
                    </p>
                    <CopyableHash value={detailState.data.original_sha256} label="original SHA-256" />
                  </div>
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      Shared Encrypted Artifact SHA-256
                    </p>
                    <CopyableHash value={detailState.data.encrypted_sha256} label="encrypted SHA-256" />
                  </div>
                </div>
              </ExpandableDetails>

              <div className="space-y-2">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[#93a3ba]">
                  Per-Recipient ML-KEM-768 Packages ({detailState.data.distributions.length})
                </p>
                {detailState.data.distributions.map((dist) => (
                  <div
                    key={dist.distribution_id}
                    className="veritas-subpanel flex flex-wrap items-center justify-between gap-2.5 p-3"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold text-[#eef2f7]">
                        {dist.full_name}{" "}
                        <span className="font-mono text-sky-300">({dist.recipient_code})</span>
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#93a3ba]">
                        {dist.kem_algorithm} + {dist.hkdf_algorithm}
                      </p>
                    </div>
                    <a
                      href={getDistributionPackageUrl(detailState.data.id, dist.recipient_id)}
                      download
                      className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-[11px] font-semibold text-sky-200 hover:bg-sky-500/25"
                    >
                      <Download aria-hidden="true" className="h-3.5 w-3.5" />
                      <span>Download .zip</span>
                    </a>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </Panel>
      </div>
    </div>
  );
}
