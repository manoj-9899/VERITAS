import {
  CheckCircle2,
  FileKey2,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  Upload,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  getRecipientKeyInfo,
  listRecipients,
  registerRecipient,
  revokeRecipient,
} from "../../api/adminApi.js";
import { resolveSubmitErrorMessage } from "../../api/client.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { CopyableHash } from "../../components/investigations/CopyableHash.jsx";
import { ConfirmDialog } from "../../components/ui/ConfirmDialog.jsx";
import { DataTable } from "../../components/ui/DataTable.jsx";
import { ExpandableDetails } from "../../components/ui/ExpandableDetails.jsx";
import { KeyValueRow } from "../../components/ui/KeyValueList.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { PaginationControls } from "../../components/ui/PaginationControls.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { SearchFilterBar } from "../../components/ui/SearchFilterBar.jsx";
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
  kem_key_fingerprint: "",
  dsa_algorithm: "ML-DSA-65",
  dsa_public_key_b64: "",
  dsa_key_fingerprint: "",
};

/**
 * Validate and extract a Recipient Desktop public identity JSON bundle.
 * Strictly refuses any JSON carrying vault secrets or ciphertexts.
 */
export function parsePublicIdentityBundle(rawJsonText) {
  const parsed = JSON.parse(rawJsonText);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Public identity bundle must be a JSON object.");
  }

  if (
    parsed.kem_secret_key_b64 ||
    parsed.dsa_secret_key_b64 ||
    parsed.encrypted_vault ||
    parsed.ciphertext_b64
  ) {
    throw new Error(
      "Refused private vault file. Export only veritas_public_identity.json from the Desktop App."
    );
  }

  const nested = parsed.registration_payload;
  const reg = nested && typeof nested === "object" ? nested : parsed;

  if (!reg.kem_public_key_b64 || !reg.dsa_public_key_b64) {
    throw new Error(
      "Selected JSON does not contain both ML-KEM-768 and ML-DSA-65 public keys."
    );
  }

  if (nested && typeof nested === "object") {
    if (
      (parsed.kem_public_key_b64 &&
        parsed.kem_public_key_b64 !== nested.kem_public_key_b64) ||
      (parsed.dsa_public_key_b64 &&
        parsed.dsa_public_key_b64 !== nested.dsa_public_key_b64) ||
      (parsed.kem_algorithm &&
        nested.kem_algorithm &&
        parsed.kem_algorithm !== nested.kem_algorithm) ||
      (parsed.dsa_algorithm &&
        nested.dsa_algorithm &&
        parsed.dsa_algorithm !== nested.dsa_algorithm)
    ) {
      throw new Error(
        "Inconsistent public identity bundle: top-level keys do not match registration_payload."
      );
    }
  }

  return {
    kem_algorithm: String(reg.kem_algorithm || "ML-KEM-768").trim(),
    kem_public_key_b64: String(reg.kem_public_key_b64).trim(),
    kem_key_fingerprint: parsed.kem_key_fingerprint
      ? String(parsed.kem_key_fingerprint).trim().toLowerCase()
      : "",
    dsa_algorithm: String(reg.dsa_algorithm || "ML-DSA-65").trim(),
    dsa_public_key_b64: String(reg.dsa_public_key_b64).trim(),
    dsa_key_fingerprint: parsed.dsa_key_fingerprint
      ? String(parsed.dsa_key_fingerprint).trim().toLowerCase()
      : "",
  };
}

/**
 * Transform form state into the exact payload expected by POST /api/recipients.
 */
export function buildRecipientRegistrationPayload(formState) {
  const payload = {
    recipient_code: formState.recipient_code.trim(),
    full_name: formState.full_name.trim(),
    kem_algorithm: (formState.kem_algorithm || "ML-KEM-768").trim(),
    kem_public_key_b64: formState.kem_public_key_b64.trim(),
    dsa_algorithm: (formState.dsa_algorithm || "ML-DSA-65").trim(),
    dsa_public_key_b64: formState.dsa_public_key_b64.trim(),
  };
  if (formState.email?.trim()) payload.email = formState.email.trim();
  if (formState.department?.trim()) payload.department = formState.department.trim();
  if (formState.designation?.trim()) payload.designation = formState.designation.trim();
  if (formState.kem_key_fingerprint?.trim()) {
    payload.kem_key_fingerprint = formState.kem_key_fingerprint.trim().toLowerCase();
  }
  if (formState.dsa_key_fingerprint?.trim()) {
    payload.dsa_key_fingerprint = formState.dsa_key_fingerprint.trim().toLowerCase();
  }
  return payload;
}

/**
 * Administrator Recipient Management console.
 * Imports and validates recipient public keys; private vault secrets are strictly rejected.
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
      const extracted = parsePublicIdentityBundle(raw);
      setForm((prev) => ({
        ...prev,
        ...extracted,
      }));
      pushToast({
        title: "Public Identity Imported",
        message: "Loaded ML-KEM-768 and ML-DSA-65 public keys and SHA-256 fingerprints cleanly.",
        tone: "success",
      });
    } catch (err) {
      setFormError(
        err instanceof SyntaxError
          ? "Unable to parse JSON identity bundle."
          : err?.message || "Unable to parse JSON identity bundle."
      );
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
      const payload = buildRecipientRegistrationPayload(form);

      const created = await registerRecipient(payload);
      setCreatedRecipient(created);
      setForm(INITIAL_FORM);
      setShowRegister(false);
      pushToast({
        title: "Recipient Registered",
        message: `${created.full_name} (${created.recipient_code}) is active for distribution.`,
        tone: "success",
      });
      await loadRecipients();
      handleInspectKeys(created);
    } catch (err) {
      const resolvedMessage = await resolveSubmitErrorMessage(err);
      setFormError(resolvedMessage);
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
    <div className="space-y-8">
      <PageHeader
        title="Authorized Recipients & Public-Key Directory"
        description="Register recipient ML-KEM-768 and ML-DSA-65 public keys, verify canonical SHA-256 key fingerprints, and manage access revocations."
        actions={
          <>
            <button
              type="button"
              onClick={loadRecipients}
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-[#347A6A] ${listState.loading ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => setShowRegister((v) => !v)}
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              {showRegister ? (
                <>
                  <X aria-hidden="true" className="h-3.5 w-3.5" />
                  <span>Close Form</span>
                </>
              ) : (
                <>
                  <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                  <span>Register Recipient</span>
                </>
              )}
            </button>
          </>
        }
      />

      {createdRecipient && (
        <div
          role="status"
          className="rounded-lg border border-[#27845B]/30 bg-[#EAF5EF] p-4 text-xs text-[#202824]"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2 font-medium text-[#27845B]">
              <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <p>
                  Recipient <span className="font-mono">{createdRecipient.recipient_code}</span> registered cleanly.
                </p>
                <p className="mt-0.5 font-normal text-[#202824]">
                  Next Step: Copy this Recipient UUID → open the Recipient Desktop App →{" "}
                  <strong className="font-semibold">My Cryptographic Keys</strong> → paste into{" "}
                  <strong className="font-semibold">Bind Recipient UUID</strong>.
                </p>
              </div>
            </div>
            <CopyableHash value={createdRecipient.id} label="recipient UUID" />
          </div>
        </div>
      )}

      {showRegister && (
        <Panel
          title="Register Post-Quantum Recipient Identity"
          subtitle="Step 1: Import exported veritas_public_identity.json · Step 2: Enter recipient code & name · Step 3: Register & copy UUID"
          icon={FileKey2}
          actions={
            <label className="vt-btn-secondary inline-flex cursor-pointer items-center gap-1.5 border-[#347A6A]/30 bg-[#E8F1ED] px-3 py-1.5 text-xs text-[#202824]">
              <Upload aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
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
          <form onSubmit={handleRegisterSubmit} className="space-y-5">
            {formError && <ErrorBanner title="Registration rejected" message={formError} />}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label htmlFor="rec-code" className="block text-xs font-medium text-[#202824]">
                  Recipient Code <span className="text-[#C34D4D]">*</span>
                </label>
                <input
                  id="rec-code"
                  type="text"
                  required
                  value={form.recipient_code}
                  onChange={(e) => setForm({ ...form, recipient_code: e.target.value })}
                  placeholder="REC-ALICE-01"
                  className="vt-input mt-1.5 w-full px-3 py-2 font-mono text-xs"
                />
              </div>

              <div>
                <label htmlFor="rec-name" className="block text-xs font-medium text-[#202824]">
                  Full Name <span className="text-[#C34D4D]">*</span>
                </label>
                <input
                  id="rec-name"
                  type="text"
                  required
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  placeholder="Alice Vance"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
              </div>

              <div>
                <label htmlFor="rec-email" className="block text-xs font-medium text-[#202824]">
                  Email <span className="font-normal text-[#929A94]">(optional)</span>
                </label>
                <input
                  id="rec-email"
                  type="email"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                  placeholder="alice@org.local"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
                <p className="mt-1 text-[11px] text-[#929A94]">
                  Use a domain suffix (e.g. alice@org.local).
                </p>
              </div>

              <div>
                <label htmlFor="rec-dept" className="block text-xs font-medium text-[#202824]">
                  Department <span className="font-normal text-[#929A94]">(optional)</span>
                </label>
                <input
                  id="rec-dept"
                  type="text"
                  value={form.department}
                  onChange={(e) => setForm({ ...form, department: e.target.value })}
                  placeholder="Security Forensics"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
              </div>

              <div>
                <label htmlFor="rec-desig" className="block text-xs font-medium text-[#202824]">
                  Designation <span className="font-normal text-[#929A94]">(optional)</span>
                </label>
                <input
                  id="rec-desig"
                  type="text"
                  value={form.designation}
                  onChange={(e) => setForm({ ...form, designation: e.target.value })}
                  placeholder="Senior Analyst"
                  className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
                />
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <div>
                <label htmlFor="rec-kem" className="block text-xs font-medium text-[#202824]">
                  ML-KEM-768 Public Key (Base64) <span className="text-[#C34D4D]">*</span>
                </label>
                <textarea
                  id="rec-kem"
                  rows={3}
                  required
                  value={form.kem_public_key_b64}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      kem_public_key_b64: e.target.value,
                      kem_key_fingerprint: "",
                    })
                  }
                  placeholder="Paste Base64 ML-KEM-768 public key (1184 bytes decoded)"
                  className="vt-input mt-1.5 w-full px-3 py-2 font-mono text-[11px]"
                />
              </div>

              <div>
                <label htmlFor="rec-dsa" className="block text-xs font-medium text-[#202824]">
                  ML-DSA-65 Public Key (Base64) <span className="text-[#C34D4D]">*</span>
                </label>
                <textarea
                  id="rec-dsa"
                  rows={3}
                  required
                  value={form.dsa_public_key_b64}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      dsa_public_key_b64: e.target.value,
                      dsa_key_fingerprint: "",
                    })
                  }
                  placeholder="Paste Base64 ML-DSA-65 public key (1952 bytes decoded)"
                  className="vt-input mt-1.5 w-full px-3 py-2 font-mono text-[11px]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#E5E5DE] pt-4">
              <p className="text-xs text-[#69736D]">
                Backend validates exact PQC public-key byte lengths and computes canonical SHA-256 fingerprints.
              </p>
              <button
                type="submit"
                disabled={isSubmitting}
                className="vt-btn-primary inline-flex items-center gap-2 px-4 py-2 text-xs disabled:opacity-50"
              >
                <KeyRound aria-hidden="true" className="h-3.5 w-3.5" />
                <span>{isSubmitting ? "Validating Keys..." : "Register Public Identity"}</span>
              </button>
            </div>
          </form>
        </Panel>
      )}

      {/* Search + Directory Table + Side Key Inspector */}
      <div className="grid gap-6 xl:grid-cols-[1.4fr_1fr]">
        <Panel
          title="Recipient Directory"
          subtitle={
            listState.data
              ? `${listState.data.total} registered recipient(s)`
              : "Querying directory..."
          }
          icon={Users}
          headingId="recipient-directory-heading"
          noPadding
        >
          <SearchFilterBar
            searchId="recipient-search"
            searchLabel="Search recipients"
            searchValue={searchInput}
            searchPlaceholder="Search code, name, or email..."
            onSearchChange={setSearchInput}
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setAppliedSearch(searchInput);
            }}
            filterId="recipient-status-filter"
            filterLabel="Filter recipient status"
            filterValue={statusFilter}
            onFilterChange={(val) => {
              setPage(1);
              setStatusFilter(val);
            }}
            filterOptions={[
              { value: "", label: "All Statuses" },
              { value: "active", label: "Active" },
              { value: "revoked", label: "Revoked" },
            ]}
          />

          {listState.loading ? (
            <div className="p-5">
              <LoadingState label="Loading recipient public-key directory..." />
            </div>
          ) : listState.error ? (
            <div className="p-5">
              <ErrorBanner
                title="Directory unavailable"
                message={listState.error}
                onRetry={loadRecipients}
              />
            </div>
          ) : items.length === 0 ? (
            <div className="p-5">
              <EmptyState
                icon={Users}
                title="No Recipients Registered"
                description="Export veritas_public_identity.json from the Recipient Desktop App and register public keys here."
                action={
                  <button
                    type="button"
                    onClick={() => setShowRegister(true)}
                    className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
                  >
                    <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                    <span>Register First Recipient</span>
                  </button>
                }
              />
            </div>
          ) : (
            <>
              <DataTable
                columns={[
                  { key: "recipient", label: "Recipient" },
                  { key: "status", label: "Status" },
                  { key: "algorithms", label: "PQC Algorithms", className: "hidden sm:table-cell" },
                  { key: "actions", label: "Actions", align: "right" },
                ]}
              >
                {items.map((rec) => (
                  <tr
                    key={rec.id}
                    className={`transition-colors hover:bg-[#F7F6F2] ${
                      selectedId === rec.id ? "bg-[#E8F1ED]/60" : ""
                    }`}
                  >
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#202824]">{rec.full_name}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#347A6A]">
                        {rec.recipient_code}
                      </p>
                      {rec.email && (
                        <p className="mt-0.5 text-[11px] text-[#69736D]">{rec.email}</p>
                      )}
                    </td>
                    <td className="px-5 py-3 align-top">
                      <StatusBadge
                        variant={rec.status === "active" ? "verified" : "revoked"}
                        label={rec.status}
                      />
                    </td>
                    <td className="hidden px-5 py-3 align-top font-mono text-[11px] text-[#69736D] sm:table-cell">
                      <p>{rec.kem_algorithm}</p>
                      <p>{rec.dsa_algorithm}</p>
                    </td>
                    <td className="px-5 py-3 text-right align-top">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleInspectKeys(rec)}
                          className="vt-btn-secondary px-2.5 py-1.5 text-[11px]"
                        >
                          Inspect Keys
                        </button>
                        {rec.status === "active" && (
                          <button
                            type="button"
                            onClick={() => setRevokeTarget(rec)}
                            className="vt-btn-danger px-2.5 py-1.5 text-[11px]"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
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
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5E5DE] pb-3">
                <div>
                  <p className="font-mono text-sm font-semibold text-[#347A6A]">
                    {keyInfoState.data.recipient_code}
                  </p>
                  <p className="mt-0.5 text-[11px] text-[#69736D]">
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

              <dl>
                <KeyValueRow label="Recipient UUID" labelWidthClass="sm:grid-cols-[8.5rem_1fr]">
                  <CopyableHash value={keyInfoState.data.recipient_id} label="recipient UUID" />
                </KeyValueRow>
                <KeyValueRow
                  label={`${keyInfoState.data.kem_algorithm} (${keyInfoState.data.kem_public_key_bytes} B)`}
                  labelWidthClass="sm:grid-cols-[8.5rem_1fr]"
                >
                  <CopyableHash value={keyInfoState.data.kem_key_fingerprint} label="KEM fingerprint" />
                </KeyValueRow>
                <KeyValueRow
                  label={`${keyInfoState.data.dsa_algorithm} (${keyInfoState.data.dsa_public_key_bytes} B)`}
                  labelWidthClass="sm:grid-cols-[8.5rem_1fr]"
                >
                  <CopyableHash value={keyInfoState.data.dsa_key_fingerprint} label="DSA fingerprint" />
                </KeyValueRow>
              </dl>

              <ExpandableDetails title="Inspect Raw Base64 Public Keys (Public Only)">
                <div className="space-y-3 text-[11px]">
                  <div>
                    <p className="mb-1 font-medium text-[#69736D]">ML-KEM-768 Public Key</p>
                    <p className="break-all rounded border border-[#E5E5DE] bg-[#F7F6F2] p-2 font-mono text-[#202824]">
                      {keyInfoState.data.kem_public_key_b64}
                    </p>
                  </div>
                  <div>
                    <p className="mb-1 font-medium text-[#69736D]">ML-DSA-65 Public Key</p>
                    <p className="break-all rounded border border-[#E5E5DE] bg-[#F7F6F2] p-2 font-mono text-[#202824]">
                      {keyInfoState.data.dsa_public_key_b64}
                    </p>
                  </div>
                </div>
              </ExpandableDetails>

              <p className="flex items-start gap-2 rounded-md border border-[#4779A8]/25 bg-[#EDF3F9] p-3 text-[11px] text-[#69736D]">
                <ShieldAlert aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#4779A8]" />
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
