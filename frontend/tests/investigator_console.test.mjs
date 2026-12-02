import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { fileURLToPath } from "node:url";

import React from "../node_modules/react/index.js";
import { renderToStaticMarkup } from "../node_modules/react-dom/server.js";
import { createServer } from "../node_modules/vite/dist/node/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");

function makeSampleReport(overrides = {}) {
  return {
    report_id: "11111111-1111-4111-8111-111111111111",
    report_version: "veritas-attribution-report-v1",
    created_at: "2026-12-01T18:10:00Z",
    timestamp_source: "investigator_backend_utc_clock_untrusted",
    uploaded_file_sha256: "a".repeat(64),
    uploaded_file_size_bytes: 65536,
    extraction_status: "EXTRACTED",
    watermark_id: "b".repeat(32),
    watermark_version: 2,
    extraction_confidence: 0.96,
    bit_agreement_ratio: 0.98,
    ecc_corrected_bits: 1,
    pages_analyzed: 2,
    event_id: "22222222-2222-4222-8222-222222222222",
    document_id: "33333333-3333-4333-8333-333333333333",
    recipient_id: "44444444-4444-4444-8444-444444444444",
    recipient_key_fingerprint: "c".repeat(64),
    session_id: "55555555-5555-4555-8555-555555555555",
    original_sha256: "d".repeat(64),
    watermarked_sha256: "e".repeat(64),
    provenance_event_timestamp: "2026-12-01T17:50:00Z",
    provenance_signature_status: "VERIFIED",
    ledger_inclusion_status: "VERIFIED",
    block_height: 1,
    block_hash: "f".repeat(64),
    merkle_root: "0".repeat(64),
    quorum_signature_count: 3,
    validator_ids: ["validator-1", "validator-2", "validator-3"],
    chain_verification_status: "VERIFIED",
    overall_attribution_status: "ATTRIBUTION_VERIFIED",
    summary: "Forensic attribution verified across watermark, ML-DSA-65 provenance, and 3-of-4 ledger.",
    evidence_chain: [
      "Leaked PDF (SHA-256 aaaaaaaaaaaaaaaa...)",
      "Extracted Watermark ID",
      "Signed Provenance Event",
      "Recipient ML-DSA-65 Verified",
      "Ledger Block (height 1)",
      "3-of-4 Quorum Certificate (validator-1, validator-2, validator-3)",
      "Verified Attribution Result (ATTRIBUTION_VERIFIED)",
    ],
    observed_evidence: [],
    cryptographically_verified_evidence: [],
    evidence_checks: [
      {
        step: "watermark_extraction",
        category: "observed",
        passed: true,
        status: "EXTRACTED",
        detail: "Extracted v2 identifier.",
      },
      {
        step: "recipient_signature_verification",
        category: "cryptographically_verified",
        passed: true,
        status: "VERIFIED",
        detail: "ML-DSA-65 signature verified.",
      },
      {
        step: "ledger_event_inclusion",
        category: "cryptographically_verified",
        passed: true,
        status: "VERIFIED",
        detail: "Included in height 1.",
      },
      {
        step: "ledger_quorum_certificate",
        category: "cryptographically_verified",
        passed: true,
        status: "VERIFIED",
        detail: "3-of-4 validator signatures verified.",
      },
    ],
    limitations: [
      "Watermark extraction is an identifier lookup, not identity authentication.",
    ],
    provenance_record_summary: { signature_algorithm: "ML-DSA-65" },
    ledger_certificate_summary: {
      chain_id: "veritas-provenance-ledger-v1",
      previous_block_hash: "1".repeat(64),
      threshold: 3,
      validator_ids: ["validator-1", "validator-2", "validator-3"],
    },
    report_hash: "9".repeat(64),
    ...overrides,
  };
}

let vite;
let StaticRouter;

test.before(async () => {
  vite = await createServer({
    root: frontendRoot,
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "silent",
    ssr: {
      noExternal: ["react-router"],
    },
  });
  ({ StaticRouter } = await vite.ssrLoadModule("react-router"));
});

test.after(async () => {
  if (vite) await vite.close();
});

test("validateSelectedPdfFile enforces PDF extension, MIME, non-empty, and backend size limits", async () => {
  const api = await vite.ssrLoadModule("/src/api/investigationsApi.js");
  assert.equal(api.validateSelectedPdfFile(null).valid, false);
  assert.equal(
    api.validateSelectedPdfFile({ name: "leak.txt", type: "text/plain", size: 128 }).valid,
    false
  );
  assert.equal(
    api.validateSelectedPdfFile({ name: "leak.pdf", type: "image/png", size: 128 }).valid,
    false
  );
  assert.equal(
    api.validateSelectedPdfFile({ name: "empty.pdf", type: "application/pdf", size: 0 }).valid,
    false
  );
  assert.equal(
    api.validateSelectedPdfFile({ name: "huge.pdf", type: "application/pdf", size: 2048 }, 1024).valid,
    false
  );
  assert.deepEqual(
    api.validateSelectedPdfFile({ name: "valid.pdf", type: "application/pdf", size: 1024 }, 2048),
    { valid: true, error: null }
  );
});

test("investigationsApi builds expected endpoints and normalizes backend/network failures", async () => {
  const api = await vite.ssrLoadModule("/src/api/investigationsApi.js");
  const { normalizeApiError } = await vite.ssrLoadModule("/src/api/client.js");

  const calls = [];
  const mockClient = {
    async get(url, opts) {
      calls.push({ method: "GET", url, opts });
      return { data: { items: [], total: 0 } };
    },
    async post(url, body, opts) {
      calls.push({ method: "POST", url, body, opts });
      return { data: makeSampleReport() };
    },
  };

  await api.listInvestigations({ page: 2, pageSize: 10, status: "ATTRIBUTION_VERIFIED" }, mockClient);
  assert.equal(calls[0].url, "/api/investigations");
  assert.equal(calls[0].opts.params.status, "ATTRIBUTION_VERIFIED");

  await api.attributeSuspectedPdf(new Blob(["%PDF-1.4"], { type: "application/pdf" }), mockClient);
  assert.equal(calls[1].url, "/api/investigations/attribute");
  assert.ok(calls[1].body instanceof FormData);

  await api.getInvestigationReport("11111111-1111-4111-8111-111111111111", mockClient);
  assert.equal(calls[2].url, "/api/investigations/11111111-1111-4111-8111-111111111111");

  await api.getInvestigationEvidence("11111111-1111-4111-8111-111111111111", mockClient);
  assert.equal(calls[3].url, "/api/investigations/11111111-1111-4111-8111-111111111111/evidence");

  assert.match(
    api.getInvestigationPdfExportUrl("11111111-1111-4111-8111-111111111111"),
    /\/api\/investigations\/11111111-1111-4111-8111-111111111111\/export\/pdf$/
  );

  const networkErr = normalizeApiError({ code: "ERR_NETWORK", message: "Network Error" });
  assert.equal(networkErr.code, "BACKEND_UNREACHABLE");
  assert.equal(networkErr.isNetworkError, true);

  const serverErr = normalizeApiError({
    response: { status: 413, data: { error: { code: "UPLOAD_TOO_LARGE", message: "Too big" } } },
  });
  assert.equal(serverErr.code, "UPLOAD_TOO_LARGE");
  assert.equal(serverErr.status, 413);
});

test("Sidebar keeps administrator routes intact and renders Investigator Console links", async () => {
  const { Sidebar } = await vite.ssrLoadModule("/src/components/layout/Sidebar.jsx");
  const html = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/investigations" }, React.createElement(Sidebar))
  );
  for (const label of [
    "Overview",
    "Documents",
    "Recipients",
    "Distribution",
    "Audit Ledger",
    "Settings",
    "Investigator Overview",
    "New Investigation",
    "Investigation History",
  ]) {
    assert.ok(html.includes(label), `Missing sidebar item: ${label}`);
  }
});

test("NewInvestigationPage renders upload zone, non-retention policy, and no stale report", async () => {
  const { NewInvestigationPage } = await vite.ssrLoadModule(
    "/src/pages/investigations/NewInvestigationPage.jsx"
  );
  const html = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations/new" },
      React.createElement(NewInvestigationPage)
    )
  );
  assert.ok(html.includes("New Forensic Attribution Investigation"));
  assert.ok(html.includes("Privacy &amp; Retention Policy"));
  assert.ok(html.includes("PDF only"));
  assert.ok(html.includes("Start Investigation") === false); // Button stays hidden until a file is picked
});

test("AttributionReportView renders verified, missing, pending, invalid, and unavailable states accurately", async () => {
  const { AttributionReportView } = await vite.ssrLoadModule(
    "/src/components/investigations/AttributionReportView.jsx"
  );

  // 1. Verified 3-of-4 report + valid report_hash badge + JSON/PDF export
  const verifiedHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations/reports/1111" },
      React.createElement(AttributionReportView, {
        report: makeSampleReport(),
        evidenceData: { report_hash_valid: true },
      })
    )
  );
  assert.ok(verifiedHtml.includes("ATTRIBUTION_VERIFIED"));
  assert.ok(verifiedHtml.includes("44444444-4444-4444-8444-444444444444"));
  assert.ok(verifiedHtml.includes("3 verified signature(s)"));
  assert.ok(verifiedHtml.includes("Required threshold: 3 of 4"));
  assert.ok(verifiedHtml.includes("Backend Hash Verified"));
  assert.ok(verifiedHtml.includes("Download JSON"));
  assert.ok(verifiedHtml.includes("Download PDF"));
  assert.ok(
    verifiedHtml.includes(
      "VERITAS verifies cryptographic evidence linking an extracted session watermark to a recipient-signed provenance event and a validator-approved ledger record. This does not independently establish physical custody, human identity, or malicious intent."
    )
  );
  // Responsive hash wrapping classes
  assert.ok(verifiedHtml.includes("break-all"));

  // 2. Watermark not found -> recipient withheld
  const notFoundHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations" },
      React.createElement(AttributionReportView, {
        report: makeSampleReport({
          overall_attribution_status: "WATERMARK_NOT_FOUND",
          extraction_status: "NOT_FOUND",
          watermark_id: null,
          event_id: null,
          recipient_id: null,
          provenance_signature_status: "NOT_CHECKED",
          ledger_inclusion_status: "NOT_CHECKED",
          chain_verification_status: "NOT_CHECKED",
          quorum_signature_count: null,
          validator_ids: [],
          evidence_checks: [
            {
              step: "watermark_extraction",
              category: "observed",
              passed: false,
              status: "NOT_FOUND",
              detail: "No signal detected.",
            },
          ],
        }),
      })
    )
  );
  assert.ok(notFoundHtml.includes("WATERMARK_NOT_FOUND"));
  assert.ok(notFoundHtml.includes("Withheld (signature not verified)"));

  // 3. Pending event -> EVENT_NOT_ANCHORED
  const pendingHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations" },
      React.createElement(AttributionReportView, {
        report: makeSampleReport({
          overall_attribution_status: "EVENT_NOT_ANCHORED",
          ledger_inclusion_status: "NOT_ANCHORED",
          chain_verification_status: "NOT_CHECKED",
          block_height: null,
          block_hash: null,
          quorum_signature_count: null,
          validator_ids: [],
        }),
      })
    )
  );
  assert.ok(pendingHtml.includes("EVENT_NOT_ANCHORED"));
  assert.ok(pendingHtml.includes("Incomplete / Pending Verification"));

  // 4. Ledger verification failure -> LEDGER_VERIFICATION_FAILED
  const failedLedgerHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations" },
      React.createElement(AttributionReportView, {
        report: makeSampleReport({
          overall_attribution_status: "LEDGER_VERIFICATION_FAILED",
          ledger_inclusion_status: "INVALID",
          chain_verification_status: "FAILED",
        }),
        evidenceData: { report_hash_valid: false },
      })
    )
  );
  assert.ok(failedLedgerHtml.includes("LEDGER_VERIFICATION_FAILED"));
  assert.ok(failedLedgerHtml.includes("Invalid Proof / Integrity Failure"));
  assert.ok(failedLedgerHtml.includes("Hash Mismatch Detected"));

  // 5. Ledger unavailable -> distinguishes outage from tampering
  const unavailHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations" },
      React.createElement(AttributionReportView, {
        report: makeSampleReport({
          overall_attribution_status: "LEDGER_UNAVAILABLE",
          ledger_inclusion_status: "UNAVAILABLE",
          chain_verification_status: "UNAVAILABLE",
        }),
      })
    )
  );
  assert.ok(unavailHtml.includes("LEDGER_UNAVAILABLE"));
  assert.ok(unavailHtml.includes("Temporarily Unavailable Validator Quorum"));
});

test("InvestigatorOverviewPage, HistoryPage, and ReportDetailPage render cleanly without errors", async () => {
  const { InvestigatorOverviewPage } = await vite.ssrLoadModule(
    "/src/pages/investigations/InvestigatorOverviewPage.jsx"
  );
  const { InvestigationHistoryPage } = await vite.ssrLoadModule(
    "/src/pages/investigations/InvestigationHistoryPage.jsx"
  );
  const { InvestigationReportDetailPage } = await vite.ssrLoadModule(
    "/src/pages/investigations/InvestigationReportDetailPage.jsx"
  );

  const ovHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/investigations" }, React.createElement(InvestigatorOverviewPage))
  );
  assert.ok(ovHtml.includes("Investigator Forensic Overview"));
  assert.ok(ovHtml.includes("New Investigation"));

  const histHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations/history" },
      React.createElement(InvestigationHistoryPage)
    )
  );
  assert.ok(histHtml.includes("Investigation History"));
  assert.ok(histHtml.includes("All Attribution Statuses"));

  const detHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/investigations/reports/11111111-1111-4111-8111-111111111111" },
      React.createElement(InvestigationReportDetailPage)
    )
  );
  assert.ok(detHtml.includes("Forensic Attribution Report"));
  assert.ok(detHtml.includes("Re-Verify &amp; Refresh"));
});

test("adminApi builds real backend routes without invented endpoints", async () => {
  const adminApi = await vite.ssrLoadModule("/src/api/adminApi.js");
  const calls = [];
  const mockClient = {
    async get(url, opts) {
      calls.push({ method: "GET", url, opts });
      return { data: { items: [], total: 0 } };
    },
    async post(url, body, opts) {
      calls.push({ method: "POST", url, body, opts });
      return { data: { ok: true } };
    },
  };

  await adminApi.listRecipients({ page: 1, pageSize: 12, search: "alice", status: "active" }, mockClient);
  assert.equal(calls[0].url, "/api/recipients");
  assert.equal(calls[0].opts.params.search, "alice");
  assert.equal(calls[0].opts.params.status, "active");

  await adminApi.getRecipientKeyInfo("rec-1", mockClient);
  assert.equal(calls[1].url, "/api/recipients/rec-1/key-info");

  await adminApi.revokeRecipient("rec-1", "Left org", mockClient);
  assert.equal(calls[2].url, "/api/recipients/rec-1/revoke");
  assert.deepEqual(calls[2].body, { reason: "Left org" });

  await adminApi.listDocuments({ page: 1, pageSize: 10, search: "brief" }, mockClient);
  assert.equal(calls[3].url, "/api/documents");

  await adminApi.getDocumentDistributions("doc-1", mockClient);
  assert.equal(calls[4].url, "/api/documents/doc-1/distributions");

  assert.match(
    adminApi.getDistributionPackageUrl("doc-1", "rec-1"),
    /\/api\/documents\/doc-1\/distributions\/rec-1\/package$/
  );

  await adminApi.listLedgerBlocks(mockClient);
  assert.equal(calls[5].url, "/api/ledger/blocks");

  await adminApi.getLedgerBlockDetail(2, mockClient);
  assert.equal(calls[6].url, "/api/ledger/blocks/2");

  await adminApi.anchorPendingLedgerEvents(["ev-1"], mockClient);
  assert.equal(calls[7].url, "/api/ledger/anchor");
  assert.deepEqual(calls[7].body, { event_ids: ["ev-1"] });
});

test("Administrator Console pages, SettingsPage, and NotFoundPage render cleanly", async () => {
  const { OverviewPage } = await vite.ssrLoadModule("/src/pages/OverviewPage.jsx");
  const { RecipientsPage } = await vite.ssrLoadModule("/src/pages/admin/RecipientsPage.jsx");
  const { DocumentsPage } = await vite.ssrLoadModule("/src/pages/admin/DocumentsPage.jsx");
  const { DistributionPage } = await vite.ssrLoadModule("/src/pages/admin/DistributionPage.jsx");
  const { AuditLedgerPage } = await vite.ssrLoadModule("/src/pages/admin/AuditLedgerPage.jsx");
  const { SettingsPage } = await vite.ssrLoadModule("/src/pages/SettingsPage.jsx");
  const { NotFoundPage } = await vite.ssrLoadModule("/src/pages/NotFoundPage.jsx");

  const ovHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/" },
      React.createElement(OverviewPage, {
        connectionState: "connected",
        healthData: {
          application: "VERITAS",
          version: "0.1.0",
          mode: "offline",
          database: { engine: "sqlite", status: "connected", schema_version: "0.1.0" },
        },
        infoData: { modules: [] },
      })
    )
  );
  assert.ok(ovHtml.includes("Security Operations Overview"));
  assert.ok(ovHtml.includes("Registered Recipients"));

  const recHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/recipients" }, React.createElement(RecipientsPage))
  );
  assert.ok(recHtml.includes("Authorized Recipients &amp; Public-Key Directory"));
  assert.ok(recHtml.includes("Register Recipient"));

  const docHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/documents" }, React.createElement(DocumentsPage))
  );
  assert.ok(docHtml.includes("Encrypted Document Vault &amp; Upload"));
  assert.ok(docHtml.includes("Encrypt &amp; Seal Envelopes"));

  const distHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/distribution" }, React.createElement(DistributionPage))
  );
  assert.ok(distHtml.includes("Key Envelope Distribution Matrix"));

  const ledHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/audit-ledger" }, React.createElement(AuditLedgerPage))
  );
  assert.ok(ledHtml.includes("Four-Validator Replicated Provenance Ledger"));

  const setHtml = renderToStaticMarkup(
    React.createElement(
      StaticRouter,
      { location: "/settings" },
      React.createElement(SettingsPage, { connectionState: "connected", healthData: { mode: "offline" } })
    )
  );
  assert.ok(setHtml.includes("Platform Configuration &amp; Boundaries"));
  assert.ok(setHtml.includes("127.0.0.1"));

  const nfHtml = renderToStaticMarkup(
    React.createElement(StaticRouter, { location: "/unknown" }, React.createElement(NotFoundPage))
  );
  assert.ok(nfHtml.includes("Unmapped Security Route"));
});
