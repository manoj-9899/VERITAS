import {
  Download,
  FileLock2,
  FileSearch,
  Lock,
  ShieldCheck,
  UserPlus,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  listDocuments,
  listProvenanceEvents,
  listRecipients,
} from "../api/adminApi.js";
import { getLedgerStatus } from "../api/investigationsApi.js";
import { StatCard } from "../components/common/StatCard.jsx";
import { RecentActivityPanel } from "../components/dashboard/RecentActivityPanel.jsx";
import { PageHeader } from "../components/ui/PageHeader.jsx";

/**
 * Light Editorial Administrator Overview ('Security Overview').
 * Prioritizes clear posture metrics, restrained workflow entry points, and real chronological activity.
 */
export function OverviewPage({ connectionState }) {
  const [metrics, setMetrics] = useState({
    loading: true,
    recipientsTotal: null,
    documentsTotal: null,
    recentProvenance: [],
    provenanceError: null,
    ledgerStatus: null,
    ledgerError: null,
  });

  const refreshMetrics = useCallback(async () => {
    setMetrics((prev) => ({
      ...prev,
      loading: true,
      provenanceError: null,
      ledgerError: null,
    }));

    const [recRes, docRes, provRes, statusRes] = await Promise.allSettled([
      listRecipients({ page: 1, pageSize: 1 }),
      listDocuments({ page: 1, pageSize: 1 }),
      listProvenanceEvents({ page: 1, pageSize: 6 }),
      getLedgerStatus(),
    ]);

    setMetrics({
      loading: false,
      recipientsTotal: recRes.status === "fulfilled" ? recRes.value.total : null,
      documentsTotal: docRes.status === "fulfilled" ? docRes.value.total : null,
      recentProvenance: provRes.status === "fulfilled" ? provRes.value.items || [] : [],
      provenanceError:
        provRes.status === "rejected"
          ? provRes.reason?.message || "Unable to fetch provenance events."
          : null,
      ledgerStatus: statusRes.status === "fulfilled" ? statusRes.value : null,
      ledgerError:
        statusRes.status === "rejected"
          ? statusRes.reason?.message || "Validator quorum status unavailable."
          : null,
    });
  }, []);

  useEffect(() => {
    refreshMetrics();
  }, [refreshMetrics]);

  const ledgerStatus = metrics.ledgerStatus;
  const quorumValue = ledgerStatus
    ? `${ledgerStatus.reachable_validators} / ${ledgerStatus.validator_count} Online`
    : connectionState === "disconnected"
      ? "Offline"
      : "—";

  const quorumNote = ledgerStatus
    ? `3-of-4 consensus ready · Block #${ledgerStatus.committed_height}`
    : connectionState === "disconnected" || metrics.ledgerError
      ? "Local backend offline · 3-of-4 threshold"
      : "Checking validator quorum";

  const quorumTone = !ledgerStatus
    ? "neutral"
    : ledgerStatus.healthy_for_commit
      ? "emerald"
      : "amber";

  return (
    <div className="space-y-8">
      <PageHeader
        title="Security Overview"
        description="Current operational posture across post-quantum document custody, authorized recipients, and the four-validator quorum."
      />

      <section aria-label="Operational metrics">
        <div className="grid gap-5 md:grid-cols-3">
          <StatCard
            title="Registered Recipients"
            value={metrics.recipientsTotal != null ? String(metrics.recipientsTotal) : "—"}
            note="Active ML-KEM-768 & ML-DSA-65 public keys"
            icon={Users}
            tone="sky"
          />
          <StatCard
            title="Encrypted Documents"
            value={metrics.documentsTotal != null ? String(metrics.documentsTotal) : "—"}
            note="AES-256-GCM sealed packages"
            icon={FileLock2}
            tone="sky"
          />
          <StatCard
            title="Validator Quorum"
            value={quorumValue}
            note={quorumNote}
            icon={ShieldCheck}
            tone={quorumTone}
            showDot={Boolean(ledgerStatus)}
          />
        </div>
      </section>

      <section aria-label="Quick operational actions">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs font-medium text-[#202824]">
            Standard Custody Workflow{" "}
            <span className="font-normal text-[#69736D]">
              — Follow steps 1 → 4 in order for every new document release
            </span>
          </p>
          <Link
            to="/audit-ledger"
            className="text-xs font-medium text-[#347A6A] hover:text-[#286454]"
          >
            Open Audit Ledger →
          </Link>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Link
            to="/recipients"
            className="veritas-panel group flex min-h-[108px] flex-col justify-between p-4 transition-colors hover:border-[#347A6A] hover:bg-[#F0EFE9]/50"
          >
            <div className="flex items-center justify-between">
              <UserPlus aria-hidden="true" className="h-5 w-5 text-[#347A6A]" />
              <span className="font-mono text-[10px] font-medium uppercase tracking-wider text-[#69736D]">
                Step 1
              </span>
            </div>
            <div className="mt-3">
              <p className="text-sm font-medium text-[#202824] transition-colors group-hover:text-[#347A6A]">
                Register Recipient
              </p>
              <p className="mt-0.5 text-xs text-[#69736D]">Import public-key bundle &amp; copy UUID</p>
            </div>
          </Link>

          <Link
            to="/documents"
            className="veritas-panel group flex min-h-[108px] flex-col justify-between p-4 transition-colors hover:border-[#347A6A] hover:bg-[#F0EFE9]/50"
          >
            <div className="flex items-center justify-between">
              <Lock aria-hidden="true" className="h-5 w-5 text-[#347A6A]" />
              <span className="font-mono text-[10px] font-medium uppercase tracking-wider text-[#69736D]">
                Step 2
              </span>
            </div>
            <div className="mt-3">
              <p className="text-sm font-medium text-[#202824] transition-colors group-hover:text-[#347A6A]">
                Encrypt Document
              </p>
              <p className="mt-0.5 text-xs text-[#69736D]">Seal PDF once with AES-256-GCM</p>
            </div>
          </Link>

          <Link
            to="/distribution"
            className="veritas-panel group flex min-h-[108px] flex-col justify-between p-4 transition-colors hover:border-[#347A6A] hover:bg-[#F0EFE9]/50"
          >
            <div className="flex items-center justify-between">
              <Download aria-hidden="true" className="h-5 w-5 text-[#347A6A]" />
              <span className="font-mono text-[10px] font-medium uppercase tracking-wider text-[#69736D]">
                Step 3
              </span>
            </div>
            <div className="mt-3">
              <p className="text-sm font-medium text-[#202824] transition-colors group-hover:text-[#347A6A]">
                Download Package
              </p>
              <p className="mt-0.5 text-xs text-[#69736D]">Export recipient .zip &amp; anchor receipts</p>
            </div>
          </Link>

          <Link
            to="/investigations/new"
            className="veritas-panel group flex min-h-[108px] flex-col justify-between p-4 transition-colors hover:border-[#347A6A] hover:bg-[#F0EFE9]/50"
          >
            <div className="flex items-center justify-between">
              <FileSearch aria-hidden="true" className="h-5 w-5 text-[#347A6A]" />
              <span className="font-mono text-[10px] font-medium uppercase tracking-wider text-[#69736D]">
                Step 4
              </span>
            </div>
            <div className="mt-3">
              <p className="text-sm font-medium text-[#202824] transition-colors group-hover:text-[#347A6A]">
                Investigate Leaked PDF
              </p>
              <p className="mt-0.5 text-xs text-[#69736D]">Verify watermark &amp; ledger proof</p>
            </div>
          </Link>
        </div>
      </section>

      <RecentActivityPanel
        events={metrics.recentProvenance}
        loading={metrics.loading}
        error={metrics.provenanceError}
      />
    </div>
  );
}
