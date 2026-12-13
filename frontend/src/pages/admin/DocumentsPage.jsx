import {
  CheckCircle2,
  Download,
  FileLock2,
  FileUp,
  Lock,
  RefreshCw,
  Send,
  Trash2,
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
import { DataTable } from "../../components/ui/DataTable.jsx";
import { ExpandableDetails } from "../../components/ui/ExpandableDetails.jsx";
import { KeyValueRow } from "../../components/ui/KeyValueList.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { PaginationControls } from "../../components/ui/PaginationControls.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { SearchFilterBar } from "../../components/ui/SearchFilterBar.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";
import { useToast } from "../../components/ui/ToastProvider.jsx";

/**
 * Administrator Document Encryption & Package Distribution Console.
 * Encrypts each uploaded PDF once with AES-256-GCM and seals per-recipient ML-KEM-768 envelopes.
 */
export function DocumentsPage() {
  const { pushToast } = useToast();
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [fileError, setFileError] = useState(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [selectedRecipients, setSelectedRecipients] = useState([]);
  const [recipientFilter, setRecipientFilter] = useState("");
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

  const handleDrop = (event) => {
    event.preventDefault();
    setIsDragOver(false);
    if (isUploading) return;
    const dropped = event.dataTransfer?.files?.[0] || null;
    handleFilePick(dropped);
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

  const filteredRecipients = activeRecipients.items.filter((rec) => {
    const q = recipientFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      rec.full_name.toLowerCase().includes(q) ||
      rec.recipient_code.toLowerCase().includes(q)
    );
  });

  const docs = docsState.data?.items || [];
  const totalPages = Math.max(1, docsState.data?.total_pages || 1);

  return (
    <div className="space-y-8">
      <PageHeader
        title="Encrypted Document Vault & Upload"
        description="Upload a confidential PDF to encrypt it once with AES-256-GCM and issue independent ML-KEM-768 key envelopes per authorized recipient."
        actions={
          <button
            type="button"
            onClick={() => {
              loadActiveRecipients();
              loadDocuments();
            }}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 text-[#347A6A] ${docsState.loading ? "animate-spin" : ""}`}
            />
            <span>Refresh Vault</span>
          </button>
        }
      />

      {/* Upload & Encrypt Workflow */}
      <Panel
        title="Upload, Encrypt & Seal Envelopes"
        subtitle="Step 1: Choose PDF & authorized active recipients · Plaintext PDF bytes are encrypted in memory and immediately discarded"
        icon={FileLock2}
        headingId="upload-encrypt-heading"
      >
        <form onSubmit={handleUploadSubmit} className="space-y-5">
          {uploadError && <ErrorBanner title="Upload failed" message={uploadError} />}
          {fileError && <ErrorBanner title="Invalid PDF" message={fileError} />}

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Left column: PDF Dropzone + Metadata */}
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="doc-pdf-upload"
                  className="block text-xs font-medium text-[#202824]"
                >
                  Source PDF Document <span className="text-[#C34D4D]">*</span>
                </label>

                <div
                  role="button"
                  tabIndex={0}
                  aria-label="Select or drop a PDF document to encrypt"
                  onClick={() => !isUploading && fileInputRef.current?.click()}
                  onKeyDown={(e) => {
                    if ((e.key === "Enter" || e.key === " ") && !isUploading) {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    if (!isUploading) setIsDragOver(true);
                  }}
                  onDragLeave={() => setIsDragOver(false)}
                  onDrop={handleDrop}
                  className={`mt-1.5 flex cursor-pointer items-center justify-between gap-3 rounded-lg border-2 border-dashed px-4 py-4 transition-colors ${
                    isDragOver
                      ? "border-[#347A6A] bg-[#E8F1ED]"
                      : "border-[#E5E5DE] bg-[#F7F6F2] hover:border-[#347A6A]/60"
                  } ${isUploading ? "cursor-not-allowed opacity-60" : ""}`}
                >
                  <input
                    id="doc-pdf-upload"
                    ref={fileInputRef}
                    type="file"
                    accept=".pdf,application/pdf"
                    disabled={isUploading}
                    onChange={(e) => handleFilePick(e.target.files?.[0] || null)}
                    className="sr-only"
                  />

                  <div className="min-w-0 flex-1">
                    {selectedFile ? (
                      <div className="flex items-center gap-2 text-xs">
                        <CheckCircle2 aria-hidden="true" className="h-4 w-4 shrink-0 text-[#27845B]" />
                        <span className="truncate font-mono font-medium text-[#202824]">
                          {selectedFile.name}
                        </span>
                        <span className="shrink-0 font-mono text-[#69736D] tabular-nums">
                          ({formatBytes(selectedFile.size)})
                        </span>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2.5">
                        <FileUp aria-hidden="true" className="h-4 w-4 shrink-0 text-[#347A6A]" />
                        <span className="text-xs text-[#69736D]">
                          Drop a PDF here or browse (max 25 MiB)
                        </span>
                      </div>
                    )}
                  </div>

                  {selectedFile ? (
                    <button
                      type="button"
                      disabled={isUploading}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleFilePick(null);
                        if (fileInputRef.current) fileInputRef.current.value = "";
                      }}
                      aria-label="Clear selected PDF"
                      className="vt-btn-secondary inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px] text-[#69736D] hover:text-[#C34D4D]"
                    >
                      <Trash2 aria-hidden="true" className="h-3 w-3" />
                      <span>Clear</span>
                    </button>
                  ) : (
                    <span className="vt-btn-secondary shrink-0 px-3 py-1.5 text-xs">
                      Browse PDF
                    </span>
                  )}
                </div>
              </div>

              <div>
                <label htmlFor="doc-title" className="block text-xs font-medium text-[#202824]">
                  Document Title <span className="text-[#C34D4D]">*</span>
                </label>
                <input
                  id="doc-title"
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Q4 Security Architecture Dossier"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
              </div>

              <div>
                <label htmlFor="doc-desc" className="block text-xs font-medium text-[#202824]">
                  Distribution Notes <span className="font-normal text-[#929A94]">(optional)</span>
                </label>
                <input
                  id="doc-desc"
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Authorized board review release"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
              </div>
            </div>

            {/* Right column: Eligible Recipients Multi-Select */}
            <div className="flex flex-col">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#202824]">
                  Authorized Active Recipients{" "}
                  <span className="ml-1 rounded bg-[#E8F1ED] px-1.5 py-0.5 font-mono text-[11px] text-[#347A6A]">
                    {selectedRecipients.length} selected
                  </span>{" "}
                  <span className="text-[#C34D4D]">*</span>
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
                    className="text-[11px] font-medium text-[#347A6A] hover:text-[#286454]"
                  >
                    {selectedRecipients.length === activeRecipients.items.length
                      ? "Clear All"
                      : "Select All Active"}
                  </button>
                )}
              </div>

              <div className="mt-1.5 flex flex-1 flex-col rounded-lg border border-[#E5E5DE] bg-[#F7F6F2] p-3">
                {activeRecipients.loading ? (
                  <p className="py-8 text-center text-xs text-[#69736D]">Loading recipients...</p>
                ) : activeRecipients.error ? (
                  <ErrorBanner title="Recipient query failed" message={activeRecipients.error} />
                ) : activeRecipients.items.length === 0 ? (
                  <div className="py-6 text-center text-xs">
                    <p className="text-[#69736D]">No active eligible recipients found.</p>
                    <Link
                      to="/recipients"
                      className="mt-2 inline-flex items-center gap-1 font-medium text-[#347A6A] hover:text-[#286454]"
                    >
                      <Users aria-hidden="true" className="h-3.5 w-3.5" />
                      <span>Register a recipient first →</span>
                    </Link>
                  </div>
                ) : (
                  <>
                    {activeRecipients.items.length > 4 && (
                      <input
                        type="search"
                        value={recipientFilter}
                        onChange={(e) => setRecipientFilter(e.target.value)}
                        placeholder="Filter active recipients..."
                        aria-label="Filter active recipients"
                        className="vt-input mb-2.5 w-full px-2.5 py-1.5 text-xs"
                      />
                    )}
                    <ul className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
                      {filteredRecipients.map((rec) => {
                        const checked = selectedRecipients.includes(rec.id);
                        return (
                          <li key={rec.id}>
                            <label
                              className={`flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs transition-colors ${
                                checked
                                  ? "border-[#347A6A] bg-[#E8F1ED] text-[#202824]"
                                  : "border-[#E5E5DE] bg-[#FFFFFF] text-[#69736D] hover:bg-[#F0EFE9] hover:text-[#202824]"
                              }`}
                            >
                              <div className="flex min-w-0 items-center gap-2.5">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() => toggleRecipient(rec.id)}
                                  className="h-3.5 w-3.5 accent-[#347A6A]"
                                />
                                <span className="truncate font-medium text-[#202824]">
                                  {rec.full_name}
                                </span>
                              </div>
                              <span className="shrink-0 font-mono text-[11px] text-[#347A6A]">
                                {rec.recipient_code}
                              </span>
                            </label>
                          </li>
                        );
                      })}
                    </ul>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#E5E5DE] pt-4">
            <p className="flex items-center gap-1.5 text-xs text-[#69736D]">
              <Lock aria-hidden="true" className="h-3.5 w-3.5 text-[#27845B]" />
              <span>
                Single AES-256-GCM ciphertext shared; unique ML-KEM-768 key envelope sealed per recipient.
              </span>
            </p>
            <button
              type="submit"
              disabled={isUploading}
              className="vt-btn-primary inline-flex items-center gap-2 px-4 py-2 text-xs disabled:opacity-50"
            >
              <Send aria-hidden="true" className="h-3.5 w-3.5" />
              <span>{isUploading ? "Encrypting & Sealing..." : "Encrypt & Seal Packages"}</span>
            </button>
          </div>
        </form>
      </Panel>

      {/* Document Registry + Sealed Packages Inspector */}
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
          noPadding
        >
          <SearchFilterBar
            searchId="doc-search"
            searchLabel="Search documents"
            searchValue={searchInput}
            searchPlaceholder="Search title or filename..."
            onSearchChange={setSearchInput}
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setAppliedSearch(searchInput);
            }}
          />

          {docsState.loading ? (
            <div className="p-5">
              <LoadingState label="Loading encrypted documents..." />
            </div>
          ) : docsState.error ? (
            <div className="p-5">
              <ErrorBanner
                title="Document list unavailable"
                message={docsState.error}
                onRetry={loadDocuments}
              />
            </div>
          ) : docs.length === 0 ? (
            <div className="p-5">
              <EmptyState
                icon={FileLock2}
                title="No Encrypted Documents Yet"
                description="Upload a PDF above to seal it with AES-256-GCM and issue per-recipient ML-KEM-768 packages."
              />
            </div>
          ) : (
            <>
              <DataTable
                columns={[
                  { key: "doc", label: "Document" },
                  { key: "size", label: "Size" },
                  { key: "envelopes", label: "Envelopes" },
                  { key: "inspect", label: "Inspect", align: "right" },
                ]}
              >
                {docs.map((doc) => {
                  const isSelected = selectedDocId === doc.id;
                  return (
                    <tr
                      key={doc.id}
                      className={`transition-colors hover:bg-[#F7F6F2] ${
                        isSelected ? "bg-[#E8F1ED]/60" : ""
                      }`}
                    >
                      <td className="px-5 py-3">
                        <p className="font-medium text-[#202824]">{doc.title}</p>
                        <p className="mt-0.5 font-mono text-[11px] text-[#69736D]">
                          {doc.original_filename}
                        </p>
                      </td>
                      <td className="px-5 py-3 font-mono text-[11px] text-[#69736D] tabular-nums">
                        {formatBytes(doc.file_size_bytes)}
                      </td>
                      <td className="px-5 py-3">
                        <StatusBadge variant="active" label={`${doc.distribution_count} sealed`} />
                      </td>
                      <td className="px-5 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => inspectDocument(doc.id)}
                          className="vt-btn-secondary px-2.5 py-1.5 text-[11px]"
                        >
                          Packages
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </DataTable>

              <PaginationControls
                padded
                page={page}
                totalPages={totalPages}
                onPrev={() => setPage((p) => Math.max(1, p - 1))}
                onNext={() => setPage((p) => p + 1)}
              />
            </>
          )}
        </Panel>

        {/* Distribution Packages & Cryptographic Digests */}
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
              description="Click 'Packages' on any encrypted document to inspect SHA-256 digests and download recipient-specific .zip archives."
            />
          ) : detailState.loading ? (
            <LoadingState label="Loading document packages..." />
          ) : detailState.error ? (
            <ErrorBanner title="Failed to load document" message={detailState.error} />
          ) : detailState.data ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5E5DE] pb-3">
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-[#202824]">
                    {detailState.data.title}
                  </p>
                  <p className="mt-0.5 font-mono text-[11px] text-[#69736D]">
                    {detailState.data.original_filename}
                  </p>
                </div>
                <StatusBadge variant="verified" label={detailState.data.encryption_algorithm} />
              </div>

              <dl>
                <KeyValueRow label="Document UUID" labelWidthClass="sm:grid-cols-[8.5rem_1fr]">
                  <CopyableHash value={detailState.data.id} label="document UUID" />
                </KeyValueRow>
                <KeyValueRow label="Original Size" labelWidthClass="sm:grid-cols-[8.5rem_1fr]">
                  <span className="font-mono tabular-nums">
                    {formatBytes(detailState.data.file_size_bytes)}
                  </span>
                </KeyValueRow>
              </dl>

              <ExpandableDetails title="Cryptographic Ciphertext & Plaintext Digests">
                <div className="space-y-2.5 text-xs">
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-[#69736D]">
                      Original Plaintext SHA-256
                    </p>
                    <div className="mt-1">
                      <CopyableHash value={detailState.data.original_sha256} label="original SHA-256" />
                    </div>
                  </div>
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-[#69736D]">
                      Shared Encrypted Artifact SHA-256
                    </p>
                    <div className="mt-1">
                      <CopyableHash value={detailState.data.encrypted_sha256} label="encrypted SHA-256" />
                    </div>
                  </div>
                </div>
              </ExpandableDetails>

              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-[#69736D]">
                    Per-Recipient ML-KEM-768 Packages ({detailState.data.distributions.length})
                  </p>
                  <Link
                    to="/distribution"
                    className="text-[11px] font-medium text-[#347A6A] hover:text-[#286454]"
                  >
                    Open Distribution Matrix →
                  </Link>
                </div>
                {detailState.data.distributions.map((dist) => {
                  const downloadAllowed =
                    dist.distribution_status === "active" && dist.recipient_status === "active";
                  return (
                    <div
                      key={dist.distribution_id}
                      className="veritas-subpanel flex flex-wrap items-center justify-between gap-2.5 p-3"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-xs font-medium text-[#202824]">
                          {dist.full_name}{" "}
                          <span className="font-mono text-[#347A6A]">({dist.recipient_code})</span>
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-[#69736D]">
                          {dist.kem_algorithm} + {dist.hkdf_algorithm}
                        </p>
                      </div>
                      {downloadAllowed ? (
                        <a
                          href={getDistributionPackageUrl(detailState.data.id, dist.recipient_id)}
                          download
                          className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px]"
                        >
                          <Download aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
                          <span>Download .zip</span>
                        </a>
                      ) : (
                        <span className="font-mono text-[11px] text-[#C34D4D]">
                          Package Disabled ({dist.recipient_status})
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}
        </Panel>
      </div>
    </div>
  );
}
