import {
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
import { ErrorBanner } from "../../components/ui/States.jsx";

/**
 * Interactive suspected-leak PDF intake, explicit submission, synchronous loading posture,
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
    <div className="space-y-8">
      <PageHeader
        title="New Forensic Attribution Investigation"
        description="Select a suspected leaked PDF and explicitly trigger watermark extraction, ML-DSA-65 signature verification, and 3-of-4 validator quorum auditing."
        actions={
          <Link
            to="/investigations/history"
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
          >
            <History aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
            <span>View Investigation History</span>
          </Link>
        }
      />

      <Panel
        title="Select Suspected Leaked PDF"
        icon={FileUp}
        badge={
          <span className="font-mono text-xs text-[#69736D]">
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
              ? "border-[#347A6A] bg-[#E8F1ED]"
              : "border-[#E5E5DE] bg-[#F7F6F2] hover:border-[#347A6A]/60 hover:bg-[#F0EFE9]/60"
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
          <div className="flex h-11 w-11 items-center justify-center rounded-md border border-[#347A6A]/25 bg-[#E8F1ED] text-[#347A6A]">
            <FileUp aria-hidden="true" className="h-5 w-5" />
          </div>
          <p className="mt-3.5 text-sm font-medium text-[#202824]">
            Drag and drop a suspected leaked <code className="font-mono text-[#347A6A]">.pdf</code> here, or click to browse
          </p>
          <p className="mt-1 text-xs text-[#69736D]">
            Client checks extension and size prior to transmission; explicit submission required.
          </p>
        </div>

        <div className="mt-4 flex items-start gap-2.5 rounded-md border border-[#4779A8]/25 bg-[#EDF3F9] p-3.5 text-xs text-[#69736D]">
          <Info aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-[#4779A8]" />
          <span>
            <strong className="text-[#202824]">Privacy &amp; Retention Policy:</strong> Uploaded
            PDFs are processed in memory for watermark extraction and cryptographic attribution; raw
            leaked document bytes are not stored in the backend database or filesystem by default.
          </span>
        </div>

        {validationError && (
          <div className="mt-4">
            <ErrorBanner title="Invalid PDF selection" message={validationError} />
          </div>
        )}

        {selectedFile && (
          <div className="veritas-subpanel mt-4 flex flex-wrap items-center justify-between gap-4 p-4">
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold text-[#202824]">{selectedFile.name}</p>
              <p className="mt-0.5 font-mono text-xs text-[#69736D] tabular-nums">
                Size: {formatBytes(selectedFile.size)} · Type: {selectedFile.type || "application/pdf"}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleClearFile}
                className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs text-[#69736D] hover:border-[#C34D4D]/40 hover:text-[#C34D4D] disabled:opacity-50"
              >
                <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                <span>Remove / Replace</span>
              </button>
              <button
                type="button"
                disabled={isSubmitting}
                onClick={handleStartInvestigation}
                className="vt-btn-primary inline-flex items-center gap-2 px-4 py-2 text-xs disabled:cursor-not-allowed disabled:opacity-50"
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
          className="veritas-panel veritas-surface-border border-[#347A6A]/35 bg-[#E8F1ED] p-5"
        >
          <div className="flex items-start gap-3">
            <Loader2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 animate-spin text-[#347A6A]" />
            <div>
              <h2 className="font-headline text-base font-medium text-[#202824]">
                Executing Synchronous Forensic Pipeline on Backend
              </h2>
              <p className="mt-1 text-xs text-[#69736D]">
                The backend executes all verification stages atomically in one request without streaming fake intermediate progress:
              </p>
              <ol className="mt-3 grid gap-1.5 sm:grid-cols-2">
                {INVESTIGATION_PIPELINE_STAGES.map((stageName, idx) => (
                  <li
                    key={stageName}
                    className="rounded border border-[#E5E5DE] bg-[#FFFFFF] px-3 py-1.5 font-mono text-xs text-[#202824]"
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
        <ErrorBanner title="Investigation Request Failed" message={submitError} />
      )}

      {report && (
        <div className="space-y-4">
          <div className="veritas-panel flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
            <p className="text-xs text-[#69736D]">
              Completed metadata-only report saved as{" "}
              <code className="font-mono text-[#347A6A]">{report.report_id}</code>
            </p>
            <Link
              to={`/investigations/reports/${report.report_id}`}
              className="vt-btn-secondary px-3 py-1.5 text-xs"
            >
              Open Permanent Report Details →
            </Link>
          </div>

          <AttributionReportView report={report} />
        </div>
      )}
    </div>
  );
}
