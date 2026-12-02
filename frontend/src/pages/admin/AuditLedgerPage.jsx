import {
  Anchor,
  CheckCircle2,
  Layers,
  Link2,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  anchorPendingLedgerEvents,
  getLedgerBlockDetail,
  listLedgerBlocks,
} from "../../api/adminApi.js";
import { getLedgerStatus, verifyLedgerCluster } from "../../api/investigationsApi.js";
import { StatCard } from "../../components/common/StatCard.jsx";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { CopyableHash } from "../../components/investigations/CopyableHash.jsx";
import { ExpandableDetails } from "../../components/ui/ExpandableDetails.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";
import { useToast } from "../../components/ui/ToastProvider.jsx";

/**
 * 4-Validator Replicated Tamper-Evident Audit Ledger Console.
 */
export function AuditLedgerPage() {
  const { pushToast } = useToast();

  const [state, setState] = useState({
    loading: true,
    error: null,
    status: null,
    blocks: [],
    verify: null,
  });
  const [isAnchoring, setIsAnchoring] = useState(false);
  const [isVerifying, setIsVerifying] = useState(false);

  const [selectedHeight, setSelectedHeight] = useState(null);
  const [blockDetailState, setBlockDetailState] = useState({
    loading: false,
    error: null,
    data: null,
  });

  const inspectBlock = useCallback(async (height) => {
    setSelectedHeight(height);
    setBlockDetailState({ loading: true, error: null, data: null });
    try {
      const data = await getLedgerBlockDetail(height);
      setBlockDetailState({ loading: false, error: null, data });
    } catch (err) {
      setBlockDetailState({
        loading: false,
        error: err?.message || `Unable to retrieve block #${height}.`,
        data: null,
      });
    }
  }, []);

  const loadLedger = useCallback(async () => {
    setState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const [statusData, blocksData, verifyData] = await Promise.all([
        getLedgerStatus(),
        listLedgerBlocks(),
        verifyLedgerCluster(),
      ]);
      const items = blocksData.items || [];
      setState({
        loading: false,
        error: null,
        status: statusData,
        blocks: items,
        verify: verifyData,
      });
      if (items.length > 0 && selectedHeight === null) {
        inspectBlock(items[items.length - 1].height);
      }
    } catch (err) {
      setState({
        loading: false,
        error: err?.message || "Unable to connect to ledger coordinator.",
        status: null,
        blocks: [],
        verify: null,
      });
    }
  }, [inspectBlock, selectedHeight]);

  useEffect(() => {
    loadLedger();
  }, [loadLedger]);

  const handleRunVerify = async () => {
    setIsVerifying(true);
    try {
      const verifyData = await verifyLedgerCluster();
      setState((prev) => ({ ...prev, verify: verifyData }));
      pushToast({
        title: verifyData.valid ? "Cluster Verification Passed" : "Ledger Integrity Issue Detected",
        message: verifyData.valid
          ? `Verified ${verifyData.reachable_verified_count}/4 validator chains cleanly.`
          : "Inspect validator discrepancy or tampered node warning below.",
        tone: verifyData.valid ? "success" : "error",
      });
    } catch (err) {
      pushToast({
        title: "Verification Failed",
        message: err?.message || "Unable to verify validator cluster.",
        tone: "error",
      });
    } finally {
      setIsVerifying(false);
    }
  };

  const handleAnchorPending = async () => {
    setIsAnchoring(true);
    try {
      const res = await anchorPendingLedgerEvents();
      pushToast({
        title: `Committed Block #${res.block_height}`,
        message: `Anchored ${res.events_anchored} event(s) with ${res.quorum_signatures_count}/4 validator votes.`,
        tone: "success",
      });
      await loadLedger();
      inspectBlock(res.block_height);
    } catch (err) {
      pushToast({
        title: "Anchoring Failed",
        message: err?.message || "Validator cluster could not anchor pending events.",
        tone: "error",
      });
    } finally {
      setIsAnchoring(false);
    }
  };

  const { status, blocks, verify } = state;

  const verifyMap = new Map(
    (verify?.validators || []).map((v) => [v.validator_id, v])
  );

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane", to: "/" }, { label: "Audit Ledger" }]}
        title="Four-Validator Replicated Provenance Ledger"
        description="Inspect independent validator node health, committed hash-chained blocks, Merkle roots, and 3-of-4 ML-DSA-65 quorum certificates."
        actions={
          <>
            <button
              type="button"
              disabled={isVerifying || state.loading}
              onClick={handleRunVerify}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40 disabled:opacity-50"
            >
              <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
              <span>{isVerifying ? "Auditing Nodes..." : "Verify Full Chain"}</span>
            </button>
            <button
              type="button"
              disabled={isAnchoring || !status || status.pending_events_count === 0}
              onClick={handleAnchorPending}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-45"
            >
              <Anchor aria-hidden="true" className="h-3.5 w-3.5" />
              <span>
                {isAnchoring
                  ? "Collecting Quorum Votes..."
                  : `Anchor Pending (${status?.pending_events_count ?? 0})`}
              </span>
            </button>
            <button
              type="button"
              onClick={loadLedger}
              aria-label="Refresh ledger telemetry"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${state.loading ? "animate-spin" : ""}`}
              />
            </button>
          </>
        }
      />

      {state.loading ? (
        <LoadingState label="Querying 4-validator cluster & ledger state..." />
      ) : state.error ? (
        <ErrorBanner
          title="Ledger coordinator unreachable"
          message={state.error}
          onRetry={loadLedger}
        />
      ) : status ? (
        <>
          {/* Summary KPI Row */}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              title="Committed Height"
              value={`#${status.committed_height}`}
              note={status.chain_id}
              milestone={`${blocks.length} committed`}
              icon={Layers}
              tone="sky"
            />
            <StatCard
              title="Validator Reachability"
              value={`${status.reachable_validators} / ${status.validator_count}`}
              note={`Required commit quorum: ${status.quorum_threshold}`}
              milestone={status.healthy_for_commit ? "Quorum Online" : "Quorum Degraded"}
              icon={Server}
              tone={status.healthy_for_commit ? "emerald" : "rose"}
            />
            <StatCard
              title="Provenance Anchor Queue"
              value={`${status.anchored_events_count} anchored`}
              note={`${status.pending_events_count} pending · ${status.error_events_count} error`}
              milestone={status.pending_events_count > 0 ? "Action Ready" : "Queue Clear"}
              icon={Anchor}
              tone={status.pending_events_count > 0 ? "amber" : "emerald"}
            />
            <StatCard
              title="Full Chain Audit"
              value={verify?.valid ? "VALID" : "ATTENTION"}
              note={
                verify?.conflict_detected
                  ? "Divergent chains detected"
                  : verify?.backend_receipt_mismatch
                    ? "Backend receipt mismatch"
                    : `${verify?.reachable_verified_count ?? 0}/4 nodes verified`
              }
              milestone={verify?.valid ? "ML-DSA-65 Verified" : "Inspect Nodes"}
              icon={ShieldCheck}
              tone={verify?.valid ? "emerald" : "rose"}
            />
          </div>

          {/* Cluster Verification Verdict Explanation */}
          {verify && (
            <div
              role="status"
              className={`rounded-lg border p-4 text-xs ${
                verify.valid && !verify.conflict_detected && !verify.backend_receipt_mismatch
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-100"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-100"
              }`}
            >
              <div className="flex items-start gap-2.5">
                {verify.valid ? (
                  <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <ShieldAlert aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                )}
                <div>
                  <p className="font-semibold">
                    {verify.valid
                      ? "Ledger Integrity Verified Across Validator Quorum"
                      : "Ledger Chain Audit Flagged Discrepancies"}
                  </p>
                  <p className="mt-1 opacity-90">
                    {verify.valid
                      ? `Reachable validators (${verify.reachable_verified_count}/4) agree on genesis block ${status.genesis_block_hash.slice(0, 12)}…, Merkle roots, and 3-of-4 ML-DSA-65 block certificates.`
                      : `Tampered validators: ${verify.tampered_validators.join(", ") || "none"} · Unreachable: ${verify.unreachable_validators.join(", ") || "none"} · Conflict: ${String(verify.conflict_detected)} · Receipt mismatch: ${String(verify.backend_receipt_mismatch)}.`}
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* 4-Validator Nodes Grid */}
          <Panel
            title="Independent Validator Nodes (127.0.0.1:8101-8104)"
            subtitle="Each node verifies ML-DSA-65 provenance events independently and enforces single-vote locks per block height"
            icon={Server}
            headingId="validators-grid-heading"
          >
            <div className="grid gap-4 md:grid-cols-2">
              {status.validators.map((node) => {
                const audit = verifyMap.get(node.validator_id);
                const isHealthy = node.reachable && node.fingerprint_verified !== false && audit?.valid !== false;
                return (
                  <article
                    key={node.validator_id}
                    className={`veritas-subpanel border-l-4 p-4 ${
                      !node.reachable
                        ? "border-l-amber-500"
                        : isHealthy
                          ? "border-l-emerald-500"
                          : "border-l-rose-500"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="font-mono text-sm font-semibold text-[#eef2f7]">
                          {node.validator_id}
                        </p>
                        <p className="font-mono text-[11px] text-sky-300">{node.endpoint_url}</p>
                      </div>
                      <StatusBadge
                        variant={!node.reachable ? "warning" : isHealthy ? "verified" : "error"}
                        label={
                          !node.reachable
                            ? "Offline / Unreachable"
                            : isHealthy
                              ? `Healthy · Height #${node.height ?? 0}`
                              : "Audit Discrepancy"
                        }
                      />
                    </div>

                    <dl className="mt-3 grid grid-cols-2 gap-2 text-[11px]">
                      <div>
                        <dt className="text-[#93a3ba]">Key Fingerprint</dt>
                        <dd className="mt-0.5 truncate font-mono text-slate-200">
                          {node.expected_fingerprint.slice(0, 18)}…
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#93a3ba]">Anchored Events</dt>
                        <dd className="mt-0.5 font-mono text-slate-200 tabular-nums">
                          {node.anchored_events_count ?? "—"}
                        </dd>
                      </div>
                    </dl>

                    {(node.error || audit?.error) && (
                      <p className="mt-2.5 rounded border border-rose-500/30 bg-rose-950/40 px-2.5 py-1.5 text-[11px] text-rose-200">
                        {node.error || audit?.error}
                      </p>
                    )}
                  </article>
                );
              })}
            </div>
          </Panel>

          {/* Block History + Detailed Certificate Inspector */}
          <div className="grid gap-6 xl:grid-cols-[1.15fr_1fr]">
            <Panel
              title="Committed Ledger Blocks"
              subtitle="Click any committed block to inspect its Merkle root and 3-of-4 validator certificate"
              icon={Link2}
              headingId="block-list-heading"
            >
              {blocks.length === 0 ? (
                <EmptyState
                  icon={Link2}
                  title="No Committed Provenance Blocks Yet"
                  description="Genesis block exists; submit a recipient provenance receipt and click 'Anchor Pending' to seal Block #1."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                        <th className="py-2.5 pr-3 font-semibold">Height</th>
                        <th className="py-2.5 pr-3 font-semibold">Events</th>
                        <th className="py-2.5 pr-3 font-semibold">Quorum</th>
                        <th className="py-2.5 text-right font-semibold">Inspect</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c2638]">
                      {[...blocks].reverse().map((blk) => (
                        <tr
                          key={blk.height}
                          className={`hover:bg-[#101726]/70 ${
                            selectedHeight === blk.height ? "bg-sky-500/5" : ""
                          }`}
                        >
                          <td className="py-3 pr-3">
                            <p className="font-mono font-semibold text-[#eef2f7]">
                              Block #{blk.height}
                            </p>
                            <p className="mt-0.5 font-mono text-[11px] text-[#93a3ba]">
                              {blk.block_hash.slice(0, 14)}…
                            </p>
                          </td>
                          <td className="py-3 pr-3 font-mono text-slate-300 tabular-nums">
                            {blk.event_count} event(s)
                          </td>
                          <td className="py-3 pr-3">
                            <StatusBadge
                              variant={
                                (blk.quorum_signatures_count || 0) >= status.quorum_threshold
                                  ? "verified"
                                  : "warning"
                              }
                              label={`${blk.quorum_signatures_count ?? 0}/4 ML-DSA`}
                            />
                          </td>
                          <td className="py-3 text-right">
                            <button
                              type="button"
                              onClick={() => inspectBlock(blk.height)}
                              className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-sky-500/40"
                            >
                              Certificate
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel
              title="Block & Quorum Certificate Detail"
              subtitle={
                selectedHeight !== null
                  ? `Committed Block #${selectedHeight}`
                  : "Select a block row to inspect"
              }
              icon={ShieldCheck}
              headingId="block-detail-heading"
            >
              {selectedHeight === null ? (
                <EmptyState
                  icon={ShieldCheck}
                  title="No Block Selected"
                  description="Pick a block height from the table to inspect previous hash links, Merkle root, event commitments, and validator signatures."
                />
              ) : blockDetailState.loading ? (
                <LoadingState label="Retrieving block certificate..." />
              ) : blockDetailState.error ? (
                <ErrorBanner title="Block inspection failed" message={blockDetailState.error} />
              ) : blockDetailState.data ? (
                <div className="space-y-4">
                  <div className="veritas-subpanel space-y-2.5 p-3.5 text-xs">
                    <div>
                      <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                        Block Hash (Height #{blockDetailState.data.block.height})
                      </p>
                      <CopyableHash value={blockDetailState.data.block.block_hash} label="block hash" />
                    </div>
                    <div>
                      <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                        Previous Block Hash
                      </p>
                      <CopyableHash
                        value={blockDetailState.data.block.previous_block_hash}
                        label="previous hash"
                      />
                    </div>
                    <div>
                      <p className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                        Events Merkle Root
                      </p>
                      <CopyableHash
                        value={blockDetailState.data.block.merkle_root}
                        label="Merkle root"
                      />
                    </div>
                  </div>

                  <div>
                    <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#93a3ba]">
                      Validator Signatures ({blockDetailState.data.certificate?.signatures?.length || 0})
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {(blockDetailState.data.certificate?.signatures || []).map((sig) => (
                        <span
                          key={sig.validator_id}
                          className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-200"
                        >
                          <CheckCircle2 aria-hidden="true" className="h-3 w-3 text-emerald-400" />
                          <span>{sig.validator_id}</span>
                        </span>
                      ))}
                    </div>
                  </div>

                  <ExpandableDetails title="Anchored Event IDs & Certificate Metadata">
                    <pre className="overflow-x-auto font-mono text-[11px] text-slate-300">
                      {JSON.stringify(
                        {
                          proposer_id: blockDetailState.data.block.proposer_id,
                          block_timestamp: blockDetailState.data.block.block_timestamp,
                          event_ids: blockDetailState.data.block.event_ids,
                          registry_snapshot_hash: blockDetailState.data.block.registry_snapshot_hash,
                        },
                        null,
                        2
                      )}
                    </pre>
                  </ExpandableDetails>
                </div>
              ) : null}
            </Panel>
          </div>
        </>
      ) : null}
    </div>
  );
}
