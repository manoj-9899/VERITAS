import {
  FileLock2,
  Link2,
  PlusCircle,
  RefreshCw,
  Send,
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
import { getLedgerStatus, verifyLedgerCluster } from "../api/investigationsApi.js";
import { StatCard } from "../components/common/StatCard.jsx";
import { StatusBadge } from "../components/common/StatusBadge.jsx";
import { ModuleReadinessPanel } from "../components/dashboard/ModuleReadinessPanel.jsx";
import { RecentActivityPanel } from "../components/dashboard/RecentActivityPanel.jsx";
import { SystemHealthPanel } from "../components/dashboard/SystemHealthPanel.jsx";
import { PageHeader } from "../components/ui/PageHeader.jsx";
import { Panel } from "../components/ui/Panel.jsx";

/**
 * Operational Administrator Control Plane Overview backed by real backend & ledger queries.
 */
export function OverviewPage({
  connectionState,
  healthData,
  infoData,
  error,
  lastCheckedAt,
}) {
  const [metrics, setMetrics] = useState({
    loading: true,
    recipientsTotal: null,
    documentsTotal: null,
    provenanceTotal: null,
    recentProvenance: [],
    provenanceError: null,
    ledgerStatus: null,
    ledgerVerify: null,
    ledgerError: null,
  });

  const refreshMetrics = useCallback(async () => {
    setMetrics((prev) => ({ ...prev, loading: true, provenanceError: null, ledgerError: null }));
    const [recRes, docRes, provRes, statusRes, verifyRes] = await Promise.allSettled([
      listRecipients({ page: 1, pageSize: 1 }),
      listDocuments({ page: 1, pageSize: 1 }),
      listProvenanceEvents({ page: 1, pageSize: 5 }),
      getLedgerStatus(),
      verifyLedgerCluster(),
    ]);

    setMetrics({
      loading: false,
      recipientsTotal: recRes.status === "fulfilled" ? recRes.value.total : null,
      documentsTotal: docRes.status === "fulfilled" ? docRes.value.total : null,
      provenanceTotal: provRes.status === "fulfilled" ? provRes.value.total : null,
      recentProvenance: provRes.status === "fulfilled" ? provRes.value.items || [] : [],
      provenanceError:
        provRes.status === "rejected"
          ? provRes.reason?.message || "Unable to fetch provenance events."
          : null,
      ledgerStatus: statusRes.status === "fulfilled" ? statusRes.value : null,
      ledgerVerify: verifyRes.status === "fulfilled" ? verifyRes.value : null,
      ledgerError:
        statusRes.status === "rejected"
          ? statusRes.reason?.message || "Validator ledger unreachable."
          : null,
    });
  }, []);

  useEffect(() => {
    refreshMetrics();
  }, [refreshMetrics]);

  const ledgerStatus = metrics.ledgerStatus;
  const ledgerVerify = metrics.ledgerVerify;

  const quorumSummary = ledgerStatus
    ? `${ledgerStatus.reachable_validators} / ${ledgerStatus.validator_count}`
    : "—";

  const ledgerTone = !ledgerStatus
    ? "neutral"
    : ledgerVerify?.valid && ledgerStatus.healthy_for_commit
      ? "emerald"
      : ledgerVerify?.conflict_detected || (ledgerVerify?.tampered_validators?.length || 0) > 0
        ? "rose"
        : "amber";

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane" }, { label: "Operations Overview" }]}
        title="Security Operations Overview"
        description="Real-time posture for post-quantum encrypted document distribution, authorized recipients, and the 4-validator provenance quorum."
        actions={
          <>
            <button
              type="button"
              onClick={refreshMetrics}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${metrics.loading ? "animate-spin" : ""}`}
              />
              <span>Refresh Telemetry</span>
            </button>
            <Link
              to="/documents"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <FileLock2 aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Encrypt &amp; Distribute PDF</span>
            </Link>
          </>
        }
      />

      {/* Primary Live Metrics */}
      <section aria-label="Operational metrics">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Registered Recipients"
            value={metrics.recipientsTotal != null ? String(metrics.recipientsTotal) : "—"}
            note="ML-KEM-768 + ML-DSA-65 keys"
            milestone="/api/recipients"
            icon={Users}
            tone="sky"
          />
          <StatCard
            title="Encrypted Documents"
            value={metrics.documentsTotal != null ? String(metrics.documentsTotal) : "—"}
            note="Single AES-256-GCM ciphertexts"
            milestone="/api/documents"
            icon={FileLock2}
            tone="sky"
          />
          <StatCard
            title="Provenance Receipts"
            value={metrics.provenanceTotal != null ? String(metrics.provenanceTotal) : "—"}
            note={
              ledgerStatus
                ? `${ledgerStatus.anchored_events_count} anchored · ${ledgerStatus.pending_events_count} pending`
                : "Backend unavailable"
            }
            milestone="/api/provenance"
            icon={ShieldCheck}
            tone={ledgerStatus?.pending_events_count > 0 ? "amber" : "emerald"}
          />
          <StatCard
            title="Validator Quorum & Height"
            value={ledgerStatus ? `Height #${ledgerStatus.committed_height}` : "—"}
            note={
              ledgerStatus
                ? `Validators online: ${quorumSummary} (threshold ${ledgerStatus.quorum_threshold})`
                : metrics.ledgerError || "Cluster unavailable"
            }
            milestone={ledgerVerify ? (ledgerVerify.valid ? "Chain Valid" : "Check Ledger") : "/api/ledger"}
            icon={Link2}
            tone={ledgerTone}
          />
        </div>
      </section>

      {/* Quick Workflows & Validator Quorum Strip */}
      <Panel
        title="Custody Operations & Quorum Readiness"
        subtitle="Direct entry points for live demonstration workflows and consensus inspection"
        icon={Link2}
        badge={
          ledgerStatus ? (
            <StatusBadge
              variant={
                ledgerVerify?.valid && ledgerStatus.healthy_for_commit
                  ? "verified"
                  : ledgerStatus.healthy_for_commit
                    ? "warning"
                    : "error"
              }
              label={
                ledgerVerify?.valid && ledgerStatus.healthy_for_commit
                  ? `Quorum Ready (${quorumSummary})`
                  : ledgerStatus.healthy_for_commit
                    ? `Audit Warning (${quorumSummary})`
                    : `Quorum Degraded (${quorumSummary})`
              }
            />
          ) : (
            <StatusBadge variant="warning" label="Ledger Unreachable" />
          )
        }
        headingId="quorum-quick-actions-heading"
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Link
            to="/recipients"
            className="veritas-subpanel vt-action-btn group flex items-center gap-3 p-3.5 hover:border-sky-500/40"
          >
            <div className="rounded-md border border-sky-500/30 bg-sky-500/10 p-2 text-sky-400">
              <UserPlus aria-hidden="true" className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-semibold text-[#eef2f7] group-hover:text-sky-200">
                Register Recipient
              </p>
              <p className="text-[11px] text-[#93a3ba]">Import public-key JSON</p>
            </div>
          </Link>

          <Link
            to="/documents"
            className="veritas-subpanel vt-action-btn group flex items-center gap-3 p-3.5 hover:border-sky-500/40"
          >
            <div className="rounded-md border border-sky-500/30 bg-sky-500/10 p-2 text-sky-400">
              <FileLock2 aria-hidden="true" className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-semibold text-[#eef2f7] group-hover:text-sky-200">
                Upload &amp; Encrypt PDF
              </p>
              <p className="text-[11px] text-[#93a3ba]">AES-256-GCM + ML-KEM</p>
            </div>
          </Link>

          <Link
            to="/distribution"
            className="veritas-subpanel vt-action-btn group flex items-center gap-3 p-3.5 hover:border-sky-500/40"
          >
            <div className="rounded-md border border-sky-500/30 bg-sky-500/10 p-2 text-sky-400">
              <Send aria-hidden="true" className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-semibold text-[#eef2f7] group-hover:text-sky-200">
                Download Packages
              </p>
              <p className="text-[11px] text-[#93a3ba]">Per-recipient .zip bundles</p>
            </div>
          </Link>

          <Link
            to="/investigations/new"
            className="veritas-subpanel vt-action-btn group flex items-center gap-3 p-3.5 hover:border-emerald-500/40"
          >
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-2 text-emerald-400">
              <PlusCircle aria-hidden="true" className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-semibold text-[#eef2f7] group-hover:text-emerald-200">
                Investigate Leaked PDF
              </p>
              <p className="text-[11px] text-[#93a3ba]">Watermark &amp; quorum proof</p>
            </div>
          </Link>
        </div>
      </Panel>

      <div className="grid gap-6 xl:grid-cols-[1.15fr_1fr]">
        <SystemHealthPanel
          connectionState={connectionState}
          healthData={healthData}
          error={error}
          lastCheckedAt={lastCheckedAt}
        />
        <RecentActivityPanel
          events={metrics.recentProvenance}
          loading={metrics.loading}
          error={metrics.provenanceError}
        />
      </div>

      <ModuleReadinessPanel
        infoData={infoData}
        connectionState={connectionState}
      />
    </div>
  );
}
