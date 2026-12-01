import { FileLock2, KeyRound, Link2, Users } from "lucide-react";
import { StatCard } from "../components/common/StatCard.jsx";
import { ModuleReadinessPanel } from "../components/dashboard/ModuleReadinessPanel.jsx";
import { RecentActivityPanel } from "../components/dashboard/RecentActivityPanel.jsx";
import { SystemHealthPanel } from "../components/dashboard/SystemHealthPanel.jsx";

const SUMMARY_CARDS = [
  {
    title: "Protected Documents",
    value: "AES-256-GCM",
    note: "Single encryption + ML-KEM envelopes",
    milestone: "/api/documents",
    icon: FileLock2,
  },
  {
    title: "Authorized Recipients",
    value: "ML-KEM / ML-DSA",
    note: "Serverless private-key posture",
    milestone: "/api/recipients",
    icon: Users,
  },
  {
    title: "Decryption Provenance",
    value: "Signed Events",
    note: "PySide6 vault + session watermarks",
    milestone: "/api/provenance",
    icon: KeyRound,
  },
  {
    title: "Audit Ledger Quorum",
    value: "3-of-4 Nodes",
    note: "Independent ML-DSA-65 validators",
    milestone: "/api/ledger/verify",
    icon: Link2,
  },
];

/**
 * Primary VERITAS operations overview page.
 */
export function OverviewPage({
  connectionState,
  healthData,
  infoData,
  error,
  lastCheckedAt,
}) {
  return (
    <div className="space-y-6">
      <section aria-labelledby="overview-heading">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1
              id="overview-heading"
              className="text-2xl font-semibold tracking-tight text-slate-100"
            >
              Security Operations Overview
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Offline-first control plane for post-quantum encrypted records,
              session watermarking, and 3-of-4 validator provenance.
            </p>
          </div>
        </div>

        <div className="mt-5 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {SUMMARY_CARDS.map((card) => (
            <StatCard key={card.title} {...card} />
          ))}
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[1.3fr_1fr]">
        <SystemHealthPanel
          connectionState={connectionState}
          healthData={healthData}
          error={error}
          lastCheckedAt={lastCheckedAt}
        />
        <RecentActivityPanel />
      </div>

      <ModuleReadinessPanel
        infoData={infoData}
        connectionState={connectionState}
      />
    </div>
  );
}
