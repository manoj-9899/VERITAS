import { Download, FileLock2, RefreshCw, Send, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  getDistributionPackageUrl,
  getDocumentDetails,
  getDocumentDistributions,
  listDocuments,
} from "../../api/adminApi.js";
import { formatBytes } from "../../api/investigationsApi.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { CopyableHash } from "../../components/investigations/CopyableHash.jsx";
import { DataTable } from "../../components/ui/DataTable.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";

/**
 * Document-to-Recipient Key Envelope Distribution Matrix.
 * Clarifies shared single-ciphertext storage versus unique per-recipient ML-KEM-768 wrapping.
 */
export function DistributionPage() {
  const [docsState, setDocsState] = useState({ loading: true, error: null, items: [] });
  const [selectedDocId, setSelectedDocId] = useState("");
  const [matrixState, setMatrixState] = useState({
    loading: false,
    error: null,
    detail: null,
    distributions: null,
  });

  const loadMatrix = useCallback(async (docId) => {
    if (!docId) return;
    setSelectedDocId(docId);
    setMatrixState({ loading: true, error: null, detail: null, distributions: null });
    try {
      const [detail, distRes] = await Promise.all([
        getDocumentDetails(docId),
        getDocumentDistributions(docId),
      ]);
      setMatrixState({
        loading: false,
        error: null,
        detail,
        distributions: distRes.distributions || [],
      });
    } catch (err) {
      setMatrixState({
        loading: false,
        error: err?.message || "Unable to load distribution matrix.",
        detail: null,
        distributions: null,
      });
    }
  }, []);

  const loadDocs = useCallback(async () => {
    setDocsState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await listDocuments({ page: 1, pageSize: 50 });
      const items = res.items || [];
      setDocsState({ loading: false, error: null, items });
      if (items.length > 0 && !selectedDocId) {
        loadMatrix(items[0].id);
      }
    } catch (err) {
      setDocsState({
        loading: false,
        error: err?.message || "Unable to fetch document catalog.",
        items: [],
      });
    }
  }, [loadMatrix, selectedDocId]);

  useEffect(() => {
    loadDocs();
  }, [loadDocs]);

  const detail = matrixState.detail;
  const rows = matrixState.distributions || [];

  return (
    <div className="space-y-8">
      <PageHeader
        title="Key Envelope Distribution Matrix"
        description="Inspect single-ciphertext encryption bindings and download recipient-specific offline .zip packages containing individual ML-KEM-768 key envelopes."
        actions={
          <button
            type="button"
            onClick={() => {
              loadDocs();
              if (selectedDocId) loadMatrix(selectedDocId);
            }}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 text-[#347A6A] ${docsState.loading ? "animate-spin" : ""}`}
            />
            <span>Refresh Matrix</span>
          </button>
        }
      />

      {docsState.loading ? (
        <LoadingState label="Loading document catalog..." />
      ) : docsState.error ? (
        <ErrorBanner title="Distribution data unavailable" message={docsState.error} onRetry={loadDocs} />
      ) : docsState.items.length === 0 ? (
        <Panel title="No Distributed Documents" icon={Send} headingId="empty-dist-heading">
          <EmptyState
            icon={FileLock2}
            title="No Encrypted Documents Found"
            description="Upload and encrypt a PDF in the Documents tab to inspect per-recipient key envelopes and download .zip packages."
          />
        </Panel>
      ) : (
        <>
          <Panel
            title="Protected Document Selection"
            icon={FileLock2}
            headingId="select-dist-doc-heading"
          >
            <div className="flex flex-wrap items-center gap-3">
              <label htmlFor="dist-doc-select" className="text-xs font-medium text-[#202824]">
                Active Document:
              </label>
              <select
                id="dist-doc-select"
                value={selectedDocId}
                onChange={(e) => loadMatrix(e.target.value)}
                className="vt-input min-w-[16rem] flex-1 px-3 py-2 text-xs"
              >
                {docsState.items.map((d) => (
                  <option key={d.id} value={d.id} className="bg-[#FFFFFF]">
                    {d.title} ({d.original_filename}) · {d.distribution_count} envelope(s)
                  </option>
                ))}
              </select>
            </div>
          </Panel>

          {matrixState.loading ? (
            <LoadingState label="Retrieving envelope distribution details..." />
          ) : matrixState.error ? (
            <ErrorBanner title="Failed to load distributions" message={matrixState.error} />
          ) : detail ? (
            <>
              <Panel
                title={`Single-Ciphertext Security Binding · ${detail.title}`}
                subtitle="Shared encrypted artifact paired with isolated per-recipient key wrapping"
                icon={ShieldCheck}
                badge={<StatusBadge variant="verified" label={detail.encryption_algorithm} />}
                headingId="doc-binding-heading"
              >
                <div className="grid gap-4 md:grid-cols-3">
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
                      Original → Encrypted Size
                    </p>
                    <p className="mt-1.5 font-mono text-xs font-medium text-[#202824] tabular-nums">
                      {formatBytes(detail.file_size_bytes)} →{" "}
                      {detail.encrypted_size_bytes != null
                        ? formatBytes(detail.encrypted_size_bytes)
                        : "—"}
                    </p>
                  </div>
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
                      Shared Ciphertext SHA-256
                    </p>
                    <div className="mt-1.5">
                      <CopyableHash value={detail.encrypted_sha256} label="encrypted SHA-256" />
                    </div>
                  </div>
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
                      Envelope Format Version
                    </p>
                    <p className="mt-1.5 font-mono text-xs font-medium text-[#347A6A]">
                      {detail.envelope_version}
                    </p>
                  </div>
                </div>
              </Panel>

              <Panel
                title={`Recipient Distribution Envelopes (${rows.length})`}
                subtitle="Download a recipient-specific .zip bundle or verify revoked recipients are blocked"
                icon={Send}
                headingId="envelope-table-heading"
                noPadding
              >
                <DataTable
                  columns={[
                    { key: "recipient", label: "Recipient" },
                    { key: "wrapping", label: "Key Wrapping" },
                    { key: "envStatus", label: "Envelope Status" },
                    { key: "recStatus", label: "Recipient Status" },
                    { key: "pkg", label: "Offline Package", align: "right" },
                  ]}
                >
                  {rows.map((row) => {
                    const downloadAvailable = row.distribution_status === "active";
                    return (
                      <tr key={row.distribution_id} className="transition-colors hover:bg-[#F7F6F2]">
                        <td className="px-5 py-3">
                          <p className="font-medium text-[#202824]">{row.full_name}</p>
                          <p className="mt-0.5 font-mono text-[11px] text-[#347A6A]">
                            {row.recipient_code}
                          </p>
                        </td>
                        <td className="px-5 py-3 font-mono text-[11px] text-[#202824]">
                          <p>{row.kem_algorithm}</p>
                          <p className="text-[#69736D]">
                            {row.hkdf_algorithm} → {row.wrapping_algorithm}
                          </p>
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge
                            variant={row.distribution_status === "active" ? "verified" : "revoked"}
                            label={row.distribution_status}
                          />
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge
                            variant={row.recipient_status === "active" ? "active" : "revoked"}
                            label={row.recipient_status}
                          />
                        </td>
                        <td className="px-5 py-3 text-right">
                          {downloadAvailable ? (
                            <a
                              href={getDistributionPackageUrl(detail.id, row.recipient_id)}
                              download
                              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px]"
                            >
                              <Download aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
                              <span>Download .zip</span>
                            </a>
                          ) : (
                            <span className="font-mono text-[11px] text-[#C34D4D]">
                              Package Disabled
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </DataTable>
              </Panel>
            </>
          ) : null}
        </>
      )}
    </div>
  );
}
