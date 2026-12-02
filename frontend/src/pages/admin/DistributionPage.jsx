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
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane", to: "/" }, { label: "Distribution" }]}
        title="Key Envelope Distribution Matrix"
        description="Inspect single-ciphertext encryption bindings and download recipient-specific offline .zip packages containing individual ML-KEM-768 key envelopes."
        actions={
          <button
            type="button"
            onClick={() => {
              loadDocs();
              if (selectedDocId) loadMatrix(selectedDocId);
            }}
            className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 text-sky-400 ${docsState.loading ? "animate-spin" : ""}`}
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
            title="Select Protected Document"
            icon={FileLock2}
            headingId="select-dist-doc-heading"
          >
            <div className="flex flex-wrap items-center gap-3">
              <label htmlFor="dist-doc-select" className="text-xs font-medium text-slate-300">
                Document:
              </label>
              <select
                id="dist-doc-select"
                value={selectedDocId}
                onChange={(e) => loadMatrix(e.target.value)}
                className="min-w-[16rem] flex-1 rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100"
              >
                {docsState.items.map((d) => (
                  <option key={d.id} value={d.id} className="bg-[#0b101b]">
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
                subtitle="Shared encrypted blob paired with isolated recipient key envelopes"
                icon={ShieldCheck}
                badge={<StatusBadge variant="verified" label={detail.encryption_algorithm} />}
                headingId="doc-binding-heading"
              >
                <div className="grid gap-4 md:grid-cols-3">
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      Original PDF Size / Encrypted Size
                    </p>
                    <p className="mt-1 font-mono text-xs text-[#eef2f7] tabular-nums">
                      {formatBytes(detail.file_size_bytes)} →{" "}
                      {detail.encrypted_size_bytes != null
                        ? formatBytes(detail.encrypted_size_bytes)
                        : "—"}
                    </p>
                  </div>
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      Shared Encrypted Artifact SHA-256
                    </p>
                    <div className="mt-1">
                      <CopyableHash value={detail.encrypted_sha256} label="encrypted SHA-256" />
                    </div>
                  </div>
                  <div className="veritas-subpanel p-3.5">
                    <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      Envelope Format Version
                    </p>
                    <p className="mt-1 font-mono text-xs text-sky-300">
                      {detail.envelope_version}
                    </p>
                  </div>
                </div>
              </Panel>

              <Panel
                title={`Recipient Distribution Envelopes (${rows.length})`}
                subtitle="GET /api/documents/{id}/distributions"
                icon={Send}
                headingId="envelope-table-heading"
              >
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                        <th className="py-2.5 pr-4 font-semibold">Recipient</th>
                        <th className="py-2.5 pr-4 font-semibold">Key Wrapping</th>
                        <th className="py-2.5 pr-4 font-semibold">Envelope Status</th>
                        <th className="py-2.5 pr-4 font-semibold">Recipient Status</th>
                        <th className="py-2.5 text-right font-semibold">Offline Package</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c2638]">
                      {rows.map((row) => {
                        const downloadAvailable = row.distribution_status === "active";
                        return (
                          <tr key={row.distribution_id} className="hover:bg-[#101726]/70">
                            <td className="py-3 pr-4">
                              <p className="font-semibold text-[#eef2f7]">{row.full_name}</p>
                              <p className="mt-0.5 font-mono text-[11px] text-sky-300">
                                {row.recipient_code}
                              </p>
                            </td>
                            <td className="py-3 pr-4 font-mono text-[11px] text-slate-300">
                              <p>{row.kem_algorithm}</p>
                              <p className="text-[#93a3ba]">
                                {row.hkdf_algorithm} → {row.wrapping_algorithm}
                              </p>
                            </td>
                            <td className="py-3 pr-4">
                              <StatusBadge
                                variant={row.distribution_status === "active" ? "verified" : "revoked"}
                                label={row.distribution_status}
                              />
                            </td>
                            <td className="py-3 pr-4">
                              <StatusBadge
                                variant={row.recipient_status === "active" ? "active" : "revoked"}
                                label={row.recipient_status}
                              />
                            </td>
                            <td className="py-3 text-right">
                              {downloadAvailable ? (
                                <a
                                  href={getDistributionPackageUrl(detail.id, row.recipient_id)}
                                  download
                                  className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-[11px] font-semibold text-sky-200 hover:bg-sky-500/25"
                                >
                                  <Download aria-hidden="true" className="h-3.5 w-3.5" />
                                  <span>Download .zip</span>
                                </a>
                              ) : (
                                <span className="font-mono text-[11px] text-rose-300">
                                  Package Disabled
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </>
          ) : null}
        </>
      )}
    </div>
  );
}
