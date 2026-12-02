import {
  AlertTriangle,
  FileUp,
  History,
  Info,
  Loader2,
  Play,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import {
  DEFAULT_MAX_UPLOAD_BYTES,
  INVESTIGATION_PIPELINE_STAGES,
  attributeSuspectedPdf,
  formatBytes,
  listInvestigations,
  validateSelectedPdfFile,
} from "../../api/investigationsApi.js";
import { AttributionReportView } from "../../components/investigations/AttributionReportView.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";

/**
 * Interactive suspected-leak PDF intake, explicit submission, honest synchronous loading state,
 * and immediate inspection of the resulting ForensicAttributionReport.
 */
export function NewInvestigationPage() {
  const fileInputRef = useRef(null);
  const [maxUploadBytes, setMaxUploadBytes] = useState(DEFAULT_MAX_UPLOAD_BYTES);
  const [selectedFile, setSelectedFile] = useState(null);
  const [validationError, setValidationError] = useState(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState(null);
  const [report, setReport] = useState(null);

  useEffect(() => {
    let active = true;
    listInvestigations({ page: 1, pageSize: 1 })
      .then((res) => {
        if (active && typeof res?.max_upload_bytes === "number" && res.max_upload_bytes > 0) {
          setMaxUploadBytes(res.max_upload_bytes);
        }
      })
      .catch(() => {
        // Keep safe default limit if backend cannot be polled before upload
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSelectFile = (file) => {
    setSubmitError(null);
    setReport(null);
    if (!file) {
      setSelectedFile(null);
      setValidationError(null);
      return;
    }
    const verdict = validateSelectedPdfFile(file, maxUploadBytes);
    if (!verdict.valid) {
      setSelectedFile(null);
      setValidationError(verdict.error);
      if (fileInputRef.current) fileInputRef.current.value = "";
      return;
    }
    setSelectedFile(file);
    setValidationError(null);
  };

  const handleClearFile = () => {
    setSelectedFile(null);
    setValidationError(null);
    setSubmitError(null);
    setReport(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setIsDragOver(false);
    if (isSubmitting) return;
    const dropped = event.dataTransfer?.files?.[0] || null;
    handleSelectFile(dropped);
  };

  const handleStartInvestigation = async () => {
    if (isSubmitting) return;
    const check = validateSelectedPdfFile(selectedFile, maxUploadBytes);
    if (!check.valid) {
      setValidationError(check.error);
      return;
    }

    setIsSubmitting(true);
    setSubmitError(null);
    setReport(null);
    try {
      const result = await attributeSuspectedPdf(selectedFile);
      setReport(result);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    } catch (err) {
      setSubmitError(err?.message || "Forensic investigation failed unexpectedly.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[
          { label: "Investigator Console", to: "/investigations" },
          { label: "New Investigation" },
        ]}
        title="New Forensic Attribution Investigation"
        description="Select a suspected leaked PDF and explicitly trigger watermark extraction, ML-DSA-65 signature verification, and 3-of-4 validator quorum auditing."
        actions={
          <Link
            to="/investigations/history"
            className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
          >
            <History aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
            <span>View Investigation History</span>
          </Link>
        }
      />

      <Panel
        title="1. Select Suspected Leaked PDF"
        icon={FileUp}
        badge={
          <span className="font-mono text-xs text-[#93a3ba]">
            PDF only · Max {formatBytes(maxUploadBytes)}
          </span>
        }
        headingId="upload-intake-heading"
      >
        <div
          role="button"
          tabIndex={0}
          aria-label="Upload suspected leaked PDF via drag and drop or file picker"
          onClick={() => !isSubmitting && fileInputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === "Enter" || e.key === " ") && !isSubmitting) {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            if (!isSubmitting) setIsDragOver(true);
          }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={handleDrop}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-10 text-center transition-colors ${
            isDragOver
              ? "border-sky-400 bg-sky-500/10"
              : "border-[#26344b] bg-[#060911] hover:border-sky-500/50 hover:bg-[#080d18]"
          } ${isSubmitting ? "cursor-not-allowed opacity-60" : ""}`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".pdf,application/pdf"
            disabled={isSubmitting}
            onChange={(e) => handleSelectFile(e.target.files?.[0] || null)}
            className="sr-only"
          />
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <FileUp aria-hidden="true" className="h-5 w-5" />
          </div>
          <p className="mt-3.5 text-sm font-medium text-[#eef2f7]">
            Drag and drop a suspected leaked <code className="font-mono text-sky-300">.pdf</code> here, or click to browse
          </p>
          <p className="mt-1 text-xs text-[#93a3ba]">
            Client checks extension and size prior to transmission; explicit submission required.
          </p>
        </div>

        <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-sky-500/25 bg-sky-500/5 p-3.5 text-xs text-slate-300">
          <Info aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
          <span>
            <strong className="text-[#eef2f7]">Privacy &amp; Retention Policy:</strong> Uploaded
            PDFs are processed in memory for watermark extraction and cryptographic attribution; raw
            leaked document bytes are not stored in the backend database or filesystem by default.
          </span>
        </div>

        {validationError && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200"
          >
            <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{validationError}</span>
          </div>
        )}

        {selectedFile && (
          <div className="veritas-subpanel mt-4 flex flex-wrap items-center justify-between gap-4 p-4">
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold text-[#eef2f7]">{selectedFile.name}</p>
              <p className="mt-0.5 font-mono text-xs text-[#93a3ba] tabular-nums">
                Size: {formatBytes(selectedFile.size)} · Type: {selectedFile.type || "application/pdf"}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleClearFile}
                className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#0b101b] px-3 py-2 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-50"
              >
                <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                <span>Remove / Replace</span>
              </button>
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleStartInvestigation}
                className="vt-action-btn inline-flex items-center gap-2 rounded-md border border-sky-500/45 bg-[#0284c7] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                    <span>Running Attribution...</span>
                  </>
                ) : (
                  <>
                    <Play aria-hidden="true" className="h-3.5 w-3.5" />
                    <span>Start Investigation</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </Panel>

      {isSubmitting && (
        <section
          aria-live="polite"
          className="veritas-panel veritas-surface-border border-sky-500/35 bg-sky-500/5 p-5"
        >
          <div className="flex items-start gap-3">
            <Loader2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 animate-spin text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-sky-200">
                Executing Synchronous Forensic Pipeline on Backend
              </h2>
              <p className="mt-1 text-xs text-slate-300">
                The backend executes all verification stages atomically in one request without streaming fake intermediate progress:
              </p>
              <ol className="mt-3 grid gap-1.5 sm:grid-cols-2">
                {INVESTIGATION_PIPELINE_STAGES.map((stageName, idx) => (
                  <li
                    key={stageName}
                    className="rounded-md border border-[#1c2638] bg-[#060911] px-3 py-1.5 font-mono text-xs text-slate-300"
                  >
                    {idx + 1}. {stageName}
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </section>
      )}

      {submitError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold">Investigation Request Failed</p>
            <p className="mt-1 text-xs text-rose-100/90">{submitError}</p>
          </div>
        </div>
      )}

      {report && (
        <div className="space-y-4">
          <div className="veritas-panel flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
            <p className="text-xs text-slate-300">
              Completed metadata-only report saved as{" "}
              <code className="font-mono text-sky-300">{report.report_id}</code>
            </p>
            <Link
              to={`/investigations/reports/${report.report_id}`}
              className="vt-action-btn rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
            >
              Open Permanent Report Details
            </Link>
          </div>
          <AttributionReportView report={report} />
        </div>
      )}
    </div>
  );
}
