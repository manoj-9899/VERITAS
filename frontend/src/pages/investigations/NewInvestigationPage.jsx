import {
  AlertTriangle,
  FileUp,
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

/**
 * Interactive suspected-leak PDF intake, explicit submission, truthful loading state,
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
    setReport(null); // Clear any prior attribution result to avoid stale report display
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
      // Do not retain uploaded PDF selection reference unnecessarily once analysis finishes
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    } catch (err) {
      setSubmitError(
        err?.message || "Forensic investigation failed unexpectedly."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            New Forensic Attribution Investigation
          </h1>
          <p className="mt-1 text-sm text-slate-300">
            Select a suspected leaked PDF and explicitly run cryptographic attribution verification.
          </p>
        </div>
        <Link
          to="/investigations/history"
          className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800"
        >
          View Investigation History
        </Link>
      </div>

      {/* Upload & Intake Card */}
      <section
        aria-labelledby="upload-intake-heading"
        className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="upload-intake-heading" className="text-base font-semibold text-slate-100">
            1. Select Suspected Leaked PDF
          </h2>
          <span className="font-mono text-xs text-slate-400">
            PDF only · Max {formatBytes(maxUploadBytes)}
          </span>
        </div>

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
          className={`mt-4 flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors ${
            isDragOver
              ? "border-sky-400 bg-sky-500/10"
              : "border-slate-700 bg-slate-950/60 hover:border-sky-500/50 hover:bg-slate-950/90"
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
          <div className="flex h-11 w-11 items-center justify-center rounded-full border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <FileUp aria-hidden="true" className="h-5 w-5" />
          </div>
          <p className="mt-3 text-sm font-medium text-slate-100">
            Drag and drop a suspected leaked <code className="font-mono text-sky-300">.pdf</code> here, or click to browse
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Selecting a file validates extension and size locally without auto-submitting.
          </p>
        </div>

        {/* Non-Retention Notice */}
        <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-sky-500/25 bg-sky-500/5 p-3 text-xs text-slate-300">
          <Info aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
          <span>
            <strong className="text-slate-100">Privacy &amp; Retention Policy:</strong> Uploaded
            PDFs are processed in memory for watermark extraction and cryptographic attribution; raw
            leaked document bytes are not stored in the backend database or filesystem by default.
          </span>
        </div>

        {/* Validation Error */}
        {validationError && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200"
          >
            <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{validationError}</span>
          </div>
        )}

        {/* Selected File Summary & Explicit Start Button */}
        {selectedFile && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-700 bg-slate-950/80 p-3.5">
            <div className="min-w-0">
              <p className="truncate text-sm font-medium text-slate-100">{selectedFile.name}</p>
              <p className="font-mono text-xs text-slate-400">
                Size: {formatBytes(selectedFile.size)} · Type: {selectedFile.type || "application/pdf"}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleClearFile}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-50"
              >
                <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                <span>Remove / Replace</span>
              </button>
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleStartInvestigation}
                className="inline-flex items-center gap-2 rounded-lg border border-sky-500/50 bg-sky-500/20 px-4 py-2 text-xs font-semibold text-sky-100 transition-colors hover:bg-sky-500/30 disabled:cursor-not-allowed disabled:opacity-50"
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
      </section>

      {/* Truthful Atomic Processing Indicator */}
      {isSubmitting && (
        <section
          aria-live="polite"
          className="veritas-surface-border rounded-xl border border-sky-500/30 bg-sky-500/5 p-5"
        >
          <div className="flex items-start gap-3">
            <Loader2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 animate-spin text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-sky-200">
                Executing Synchronous Forensic Pipeline on Backend
              </h2>
              <p className="mt-1 text-xs text-slate-300">
                The backend runs all verification stages atomically in a single HTTP request and does
                not stream intermediate stage updates. Stages executed on server:
              </p>
              <ol className="mt-3 grid gap-1.5 sm:grid-cols-2">
                {INVESTIGATION_PIPELINE_STAGES.map((stageName, idx) => (
                  <li
                    key={stageName}
                    className="rounded border border-slate-800 bg-slate-950/70 px-3 py-1.5 font-mono text-xs text-slate-300"
                  >
                    {idx + 1}. {stageName}
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </section>
      )}

      {/* Submission Error */}
      {submitError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold">Investigation Request Failed</p>
            <p className="mt-1 text-xs text-rose-100/90">{submitError}</p>
          </div>
        </div>
      )}

      {/* Attribution Report Result */}
      {report && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#0c1220] px-5 py-3">
            <p className="text-xs text-slate-300">
              Completed metadata-only report saved as{" "}
              <code className="font-mono text-sky-300">{report.report_id}</code>
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Link
                to={`/investigations/reports/${report.report_id}`}
                className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
              >
                Open Permanent Report Details
              </Link>
            </div>
          </div>
          <AttributionReportView report={report} />
        </div>
      )}
    </div>
  );
}
