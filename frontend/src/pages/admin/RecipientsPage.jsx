import {
  CheckCircle2,
  FileKey2,
  Filter,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  getRecipientKeyInfo,
  listRecipients,
  registerRecipient,
  revokeRecipient,
} from "../../api/adminApi.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { CopyableHash } from "../../components/investigations/CopyableHash.jsx";
import { ConfirmDialog } from "../../components/ui/ConfirmDialog.jsx";
import { ExpandableDetails } from "../../components/ui/ExpandableDetails.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";
import { useToast } from "../../components/ui/ToastProvider.jsx";

const INITIAL_FORM = {
  recipient_code: "",
  full_name: "",
  email: "",
  department: "",
  designation: "",
  kem_algorithm: "ML-KEM-768",
  kem_public_key_b64: "",
  dsa_algorithm: "ML-DSA-65",
  dsa_public_key_b64: "",
};

/**
 * Administrator Recipient Management console.
 * Only imports and validates recipient public keys; private keys are never accepted or displayed.
 */
export function RecipientsPage() {
  const { pushToast } = useToast();
  const identityFileRef = useRef(null);

  const [page, setPage] = useState(1);
  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const [listState, setListState] = useState({ loading: true, error: null, data: null });
  const [showRegister, setShowRegister] = useState(false);
  const [form, setForm] = useState(INITIAL_FORM);
  const [formError, setFormError] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [createdRecipient, setCreatedRecipient] = useState(null);

  const [selectedId, setSelectedId] = useState(null);
  const [keyInfoState, setKeyInfoState] = useState({ loading: false, error: null, data: null });

  const [revokeTarget, setRevokeTarget] = useState(null);
  const [isRevoking, setIsRevoking] = useState(false);

  const loadRecipients = useCallback(async () => {
    setListState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const data = await listRecipients({
        page,
        pageSize: 12,
        search: appliedSearch,
        status: statusFilter,
      });
      setListState({ loading: false, error: null, data });
    } catch (err) {
      setListState({
        loading: false,
        error: err?.message || "Failed to load registered recipients.",
        data: null,
      });
    }
  }, [page, appliedSearch, statusFilter]);

  useEffect(() => {
    loadRecipients();
  }, [loadRecipients]);

  const handleInspectKeys = useCallback(async (recipient) => {
    setSelectedId(recipient.id);
    setKeyInfoState({ loading: true, error: null, data: null });
    try {
      const info = await getRecipientKeyInfo(recipient.id);
      setKeyInfoState({ loading: false, error: null, data: info });
    } catch (err) {
      setKeyInfoState({
        loading: false,
        error: err?.message || "Unable to fetch recipient public-key metadata.",
        data: null,
      });
    }
  }, []);

  const handleImportPublicJson = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setFormError(null);
    try {
      const raw = await file.text();
      const parsed = JSON.parse(raw);
      const reg = parsed.registration_payload || parsed;

      if (!reg.kem_public_key_b64 || !reg.dsa_public_key_b64) {
        setFormError(
          "Selected JSON does not contain both ML-KEM-768 and ML-DSA-65 public keys."
        );
        return;
      }
      if (parsed.kem_secret_key_b64 || parsed.dsa_secret_key_b64 || parsed.encrypted_vault) {
        setFormError(
          "Refused private vault file. Export only veritas_public_identity.json from the Desktop App."
        );
        return;
      }

      setForm((prev) => ({
        ...prev,
        kem_algorithm: reg.kem_algorithm || "ML-KEM-768",
        kem_public_key_b64: reg.kem_public_key_b64,
        dsa_algorithm: reg.dsa_algorithm || "ML-DSA-65",
        dsa_public_key_b64: reg.dsa_public_key_b64,
      }));
      pushToast({
        title: "Public Identity Imported",
        message: "Loaded ML-KEM-768 and ML-DSA-65 public keys cleanly.",
        tone: "success",
      });
    } catch {
      setFormError("Unable to parse JSON identity bundle.");
    } finally {
      if (identityFileRef.current) identityFileRef.current.value = "";
    }
  };

  const handleRegisterSubmit = async (event) => {
    event.preventDefault();
    setFormError(null);

    if (!form.recipient_code.trim() || !form.full_name.trim()) {
      setFormError("Recipient Code and Full Name are required.");
      return;
    }
    if (!form.kem_public_key_b64.trim() || !form.dsa_public_key_b64.trim()) {
      setFormError("Both ML-KEM-768 and ML-DSA-65 base64 public keys are required.");
      return;
    }

    setIsSubmitting(true);
    try {
      const payload = {
        recipient_code: form.recipient_code.trim(),
        full_name: form.full_name.trim(),
        kem_algorithm: form.kem_algorithm.trim() || "ML-KEM-768",
        kem_public_key_b64: form.kem_public_key_b64.trim(),
        dsa_algorithm: form.dsa_algorithm.trim() || "ML-DSA-65",
        dsa_public_key_b64: form.dsa_public_key_b64.trim(),
      };
      if (form.email.trim()) payload.email = form.email.trim();
      if (form.department.trim()) payload.department = form.department.trim();
      if (form.designation.trim()) payload.designation = form.designation.trim();

      const created = await registerRecipient(payload);
      setCreatedRecipient(created);
      setForm(INITIAL_FORM);
      pushToast({
        title: "Recipient Registered",
        message: `${created.full_name} (${created.recipient_code}) is active for distribution.`,
        tone: "success",
      });
      await loadRecipients();
      handleInspectKeys(created);
    } catch (err) {
      setFormError(err?.message || "Failed to register recipient public keys.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleConfirmRevoke = async (reason) => {
    if (!revokeTarget) return;
    setIsRevoking(true);
    try {
      const updated = await revokeRecipient(revokeTarget.id, reason);
      pushToast({
        title: "Recipient Revoked",
        message: `${updated.recipient_code} can no longer receive future encrypted documents.`,
        tone: "info",
      });
      setRevokeTarget(null);
      await loadRecipients();
      if (selectedId === updated.id) {
        handleInspectKeys(updated);
      }
    } catch (err) {
      pushToast({
        title: "Revocation Failed",
        message: err?.message || "Unable to revoke recipient.",
        tone: "error",
      });
    } finally {
      setIsRevoking(false);
    }
  };

  const items = listState.data?.items || [];
  const totalPages = Math.max(1, listState.data?.total_pages || 1);

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane", to: "/" }, { label: "Recipients" }]}
        title="Authorized Recipients & Public-Key Directory"
        description="Register recipient ML-KEM-768 and ML-DSA-65 public keys, inspect key fingerprints, and enforce access revocations. Private keys remain strictly offline on recipient devices."
        actions={
          <>
            <button
              type="button"
              onClick={loadRecipients}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${listState.loading ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => setShowRegister((v) => !v)}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              <span>{showRegister ? "Hide Registration Form" : "Register Recipient"}</span>
            </button>
          </>
        }
      />

      {createdRecipient && (
        <div
          role="status"
          className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs text-emerald-100"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-emerald-200">
              <CheckCircle2 aria-hidden="true" className="h-4 w-4 text-emerald-400" />
              <span>
                Recipient {createdRecipient.recipient_code} registered. Copy the Recipient UUID into the Desktop App to complete identity binding:
              </span>
            </div>
            <CopyableHash value={createdRecipient.id} label="recipient UUID" />
          </div>
        </div>
      )}

      {showRegister && (
        <Panel
          title="Register Post-Quantum Recipient Identity"
          subtitle="Import veritas_public_identity.json or paste Base64 ML-KEM-768 & ML-DSA-65 public keys"
          icon={FileKey2}
          actions={
            <label className="vt-action-btn inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-1.5 text-xs font-medium text-sky-300 hover:border-sky-500/40">
              <Upload aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Import Public Identity JSON</span>
              <input
                ref={identityFileRef}
                type="file"
                accept=".json,application/json"
                onChange={handleImportPublicJson}
                className="sr-only"
              />
            </label>
          }
          headingId="register-recipient-heading"
        >
          <form onSubmit={handleRegisterSubmit} className="space-y-4">
            {formError && <ErrorBanner title="Registration rejected" message={formError} />}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label htmlFor="rec-code" className="block text-xs font-medium text-slate-300">
                  Recipient Code <span className="text-rose-400">*</span>
                </label>
                <input
                  id="rec-code"
                  type="text"
                  required
                  value={form.recipient_code}
                  onChange={(e) => setForm({ ...form, recipient_code: e.target.value })}
                  placeholder="REC-ALICE-01"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="rec-name" className="block text-xs font-medium text-slate-300">
                  Full Name <span className="text-rose-400">*</span>
                </label>
                <input
                  id="rec-name"
                  type="text"
                  required
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  placeholder="Alice Vance"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="rec-email" className="block text-xs font-medium text-slate-300">
                  Email (optional)
                </label>
                <input
                  id="rec-email"
                  type="email"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                  placeholder="alice@org.local"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="rec-dept" className="block text-xs font-medium text-slate-300">
                  Department (optional)
                </label>
                <input
                  id="rec-dept"
                  type="text"
                  value={form.department}
                  onChange={(e) => setForm({ ...form, department: e.target.value })}
                  placeholder="Security Forensics"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="rec-desig" className="block text-xs font-medium text-slate-300">
                  Designation (optional)
                </label>
                <input
                  id="rec-desig"
                  type="text"
                  value={form.designation}
                  onChange={(e) => setForm({ ...form, designation: e.target.value })}
                  placeholder="Senior Analyst"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <div>
                <label htmlFor="rec-kem" className="block text-xs font-medium text-slate-300">
                  ML-KEM-768 Public Key (Base64) <span className="text-rose-400">*</span>
                </label>
                <textarea
                  id="rec-kem"
                  rows={3}
                  required
                  value={form.kem_public_key_b64}
                  onChange={(e) => setForm({ ...form, kem_public_key_b64: e.target.value })}
                  placeholder="Paste Base64 ML-KEM-768 public key (1184 bytes decoded)"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-500"
                />
              </div>

              <div>
                <label htmlFor="rec-dsa" className="block text-xs font-medium text-slate-300">
                  ML-DSA-65 Public Key (Base64) <span className="text-rose-400">*</span>
                </label>
                <textarea
                  id="rec-dsa"
                  rows={3}
                  required
                  value={form.dsa_public_key_b64}
                  onChange={(e) => setForm({ ...form, dsa_public_key_b64: e.target.value })}
                  placeholder="Paste Base64 ML-DSA-65 public key (1952 bytes decoded)"
                  className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-500"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1c2638] pt-4">
              <p className="text-xs text-[#93a3ba]">
                Backend validates exact PQC public key byte lengths and computes canonical SHA-256 fingerprints.
              </p>
              <button
                type="submit"
                disabled={isSubmitting}
                className="vt-action-btn inline-flex items-center gap-2 rounded-md border border-sky-500/40 bg-[#0284c7] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                <KeyRound aria-hidden="true" className="h-3.5 w-3.5" />
                <span>{isSubmitting ? "Validating Keys..." : "Register Public Identity"}</span>
              </button>
            </div>
          </form>
        </Panel>
      )}

      {/* Search + Table + Side Key Inspector */}
      <div className="grid gap-6 xl:grid-cols-[1.45fr_1fr]">
        <Panel
          title="Recipient Directory"
          subtitle={
            listState.data
              ? `${listState.data.total} registered recipient(s)`
              : "Querying directory..."
          }
          icon={Users}
          headingId="recipient-directory-heading"
        >
          {/* Filter Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setAppliedSearch(searchInput);
            }}
            className="mb-4 flex flex-wrap items-center gap-2.5"
          >
            <div className="relative min-w-[14rem] flex-1">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#93a3ba]"
              />
              <label htmlFor="recipient-search" className="sr-only">
                Search recipients
              </label>
              <input
                id="recipient-search"
                type="search"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search code, name, or email..."
                className="w-full rounded-md border border-[#26344b] bg-[#060911] py-2 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <div className="flex items-center gap-2 rounded-md border border-[#26344b] bg-[#060911] px-2.5 py-1.5">
              <Filter aria-hidden="true" className="h-3.5 w-3.5 text-[#93a3ba]" />
              <label htmlFor="recipient-status-filter" className="sr-only">
                Filter recipient status
              </label>
              <select
                id="recipient-status-filter"
                value={statusFilter}
                onChange={(e) => {
                  setPage(1);
                  setStatusFilter(e.target.value);
                }}
                className="bg-transparent text-xs text-slate-200 focus:outline-none"
              >
                <option value="" className="bg-[#0b101b]">All Statuses</option>
                <option value="active" className="bg-[#0b101b]">Active</option>
                <option value="revoked" className="bg-[#0b101b]">Revoked</option>
              </select>
            </div>

            <button
              type="submit"
              className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40"
            >
              Search
            </button>
          </form>

          {listState.loading ? (
            <LoadingState label="Loading recipient public-key directory..." />
          ) : listState.error ? (
            <ErrorBanner
              title="Directory unavailable"
              message={listState.error}
              onRetry={loadRecipients}
            />
          ) : items.length === 0 ? (
            <EmptyState
              icon={Users}
              title="No Recipients Registered"
              description="Export veritas_public_identity.json from the Recipient Desktop App and register public keys here."
              action={
                <button
                  type="button"
                  onClick={() => setShowRegister(true)}
                  className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
                >
                  <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                  <span>Register First Recipient</span>
                </button>
              }
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                      <th className="py-2.5 pr-3 font-semibold">Recipient</th>
                      <th className="py-2.5 pr-3 font-semibold">Status</th>
                      <th className="hidden py-2.5 pr-3 font-semibold sm:table-cell">PQC Algorithms</th>
                      <th className="py-2.5 text-right font-semibold">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2638]">
                    {items.map((rec) => (
                      <tr
                        key={rec.id}
                        className={`transition-colors hover:bg-[#101726]/70 ${
                          selectedId === rec.id ? "bg-sky-500/5" : ""
                        }`}
                      >
                        <td className="py-3 pr-3">
                          <p className="font-semibold text-[#eef2f7]">{rec.full_name}</p>
                          <p className="mt-0.5 font-mono text-[11px] text-sky-300">
                            {rec.recipient_code}
                          </p>
                          {rec.email && (
                            <p className="mt-0.5 text-[11px] text-[#93a3ba]">{rec.email}</p>
                          )}
                        </td>
                        <td className="py-3 pr-3 align-top">
                          <StatusBadge
                            variant={rec.status === "active" ? "verified" : "revoked"}
                            label={rec.status}
                          />
                        </td>
                        <td className="hidden py-3 pr-3 align-top font-mono text-[11px] text-[#93a3ba] sm:table-cell">
                          <p>{rec.kem_algorithm}</p>
                          <p>{rec.dsa_algorithm}</p>
                        </td>
                        <td className="py-3 text-right align-top">
                          <div className="inline-flex flex-wrap justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={() => handleInspectKeys(rec)}
                              className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-sky-500/40"
                            >
                              Inspect Keys
                            </button>
                            {rec.status === "active" && (
                              <button
                                type="button"
                                onClick={() => setRevokeTarget(rec)}
                                className="vt-action-btn rounded-md border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/20"
                              >
                                Revoke
                              </button>
                            )}
                          </div>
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

        {/* Key Inspector Panel */}
        <Panel
          title="Public-Key Fingerprint Inspector"
          subtitle="Verified backend key fingerprints & byte lengths"
          icon={KeyRound}
          headingId="key-inspector-heading"
        >
          {!selectedId ? (
            <EmptyState
              icon={KeyRound}
              title="Select a Recipient"
              description="Choose 'Inspect Keys' on any registered recipient row to view SHA-256 key fingerprints and copy their Recipient UUID."
            />
          ) : keyInfoState.loading ? (
            <LoadingState label="Retrieving public key metadata..." />
          ) : keyInfoState.error ? (
            <ErrorBanner title="Key inspection failed" message={keyInfoState.error} />
          ) : keyInfoState.data ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="font-mono text-sm font-semibold text-sky-300">
                    {keyInfoState.data.recipient_code}
                  </p>
                  <p className="mt-0.5 text-[11px] text-[#93a3ba]">
                    Registered: {new Date(keyInfoState.data.key_registered_at).toLocaleString()}
                  </p>
                </div>
                <StatusBadge
                  variant={keyInfoState.data.eligible_for_distribution ? "verified" : "revoked"}
                  label={
                    keyInfoState.data.eligible_for_distribution
                      ? "Distribution Eligible"
                      : "Ineligible / Revoked"
                  }
                />
              </div>

              <div className="veritas-subpanel space-y-3 p-3.5">
                <div>
                  <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    Recipient UUID (For Desktop Binding)
                  </p>
                  <div className="mt-1">
                    <CopyableHash value={keyInfoState.data.recipient_id} label="recipient UUID" />
                  </div>
                </div>

                <div>
                  <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    {keyInfoState.data.kem_algorithm} Fingerprint ({keyInfoState.data.kem_public_key_bytes} B)
                  </p>
                  <div className="mt-1">
                    <CopyableHash
                      value={keyInfoState.data.kem_key_fingerprint}
                      label="KEM fingerprint"
                    />
                  </div>
                </div>

                <div>
                  <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    {keyInfoState.data.dsa_algorithm} Fingerprint ({keyInfoState.data.dsa_public_key_bytes} B)
                  </p>
                  <div className="mt-1">
                    <CopyableHash
                      value={keyInfoState.data.dsa_key_fingerprint}
                      label="DSA fingerprint"
                    />
                  </div>
                </div>
              </div>

              <ExpandableDetails title="Inspect Raw Base64 Public Keys (Public Only)">
                <div className="space-y-3 text-[11px]">
                  <div>
                    <p className="mb-1 font-medium text-[#93a3ba]">ML-KEM-768 Public Key</p>
                    <p className="break-all rounded border border-[#1c2638] bg-[#060911] p-2 font-mono text-slate-300">
                      {keyInfoState.data.kem_public_key_b64}
                    </p>
                  </div>
                  <div>
                    <p className="mb-1 font-medium text-[#93a3ba]">ML-DSA-65 Public Key</p>
                    <p className="break-all rounded border border-[#1c2638] bg-[#060911] p-2 font-mono text-slate-300">
                      {keyInfoState.data.dsa_public_key_b64}
                    </p>
                  </div>
                </div>
              </ExpandableDetails>

              <p className="flex items-start gap-2 rounded-md border border-[#1c2638] bg-[#080d17] p-3 text-[11px] text-[#93a3ba]">
                <ShieldAlert aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" />
                <span>
                  Historical provenance events signed prior to revocation remain valid for historical leak investigations.
                </span>
              </p>
            </div>
          ) : null}
        </Panel>
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title={`Revoke ${revokeTarget?.full_name || "Recipient"}?`}
        description={`Revoking ${revokeTarget?.recipient_code || ""} immediately blocks future encrypted document distributions. Historical decryption events remain verifiable on the ledger.`}
        confirmLabel="Revoke Access"
        reasonLabel="Audit Reason (optional)"
        reasonPlaceholder="e.g., Employee offboarded or key rotation"
        isSubmitting={isRevoking}
        onCancel={() => !isRevoking && setRevokeTarget(null)}
        onConfirm={handleConfirmRevoke}
      />
    </div>
  );
}
