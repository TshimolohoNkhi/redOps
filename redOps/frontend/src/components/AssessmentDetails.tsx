import { useEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { Activity, Clock3, Play, Radar, ShieldCheck, X } from "lucide-react";
import type { Assessment, AssessmentEnvironment, AssessmentTarget, HostDiscoveryRun, NetworkDiscoveryRun, ScanJob, ScanRun } from "../types";
import { environmentLabel, jobIsActive, potentialPlaintextService, serviceLabel, targetLabel, triggerLabel } from "../types";
import { PartialBadge, ScanActivity, ScanProgress } from "./ScanProgress";

type Props = { assessment: Assessment; onClose: () => void; onNetworkScanComplete?: () => void };

const resultStyle: Record<ScanRun["outcome"], string> = {
  open: "text-emerald-300",
  closed: "text-zinc-300",
  timedOut: "text-amber-300",
  unreachable: "text-red-300",
};

const resultLabel: Record<ScanRun["outcome"], string> = {
  open: "Port accepted a connection",
  closed: "Port refused the connection",
  timedOut: "No response before timeout",
  unreachable: "Target could not be reached",
};

const portOutcomeLabel: Record<HostDiscoveryRun["results"][number]["outcome"], string> = {
  open: "Open",
  closed: "Closed",
  timedOut: "Timed out",
  unreachable: "Unreachable",
};

export default function AssessmentDetails({ assessment, onClose, onNetworkScanComplete }: Props) {
  const [runs, setRuns] = useState<ScanRun[]>([]);
  const [discoveryRuns, setDiscoveryRuns] = useState<HostDiscoveryRun[]>([]);
  const [networkRuns, setNetworkRuns] = useState<NetworkDiscoveryRun[]>([]);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [rangeToConfirm, setRangeToConfirm] = useState<{ environment: AssessmentEnvironment; targetIndex: number } | null>(null);
  const [rangePermissionConfirmed, setRangePermissionConfirmed] = useState(false);

  const jobsById = Object.fromEntries(jobs.map((job) => [job.id, job]));
  const anyActive = jobs.some(jobIsActive);
  const wasActive = useRef<Set<string>>(new Set());

  // The saved results (finished scans only; a running scan saves when it ends).
  function loadResults() {
    return Promise.all([
      invoke<ScanRun[]>("list_scan_runs", { assessmentId: assessment.id }),
      invoke<HostDiscoveryRun[]>("list_discovery_runs", { assessmentId: assessment.id }),
      invoke<NetworkDiscoveryRun[]>("list_network_discovery_runs", { assessmentId: assessment.id }),
    ]).then(([checks, discoveries, networkDiscoveries]) => {
      setRuns(checks);
      setDiscoveryRuns(discoveries);
      setNetworkRuns(networkDiscoveries);
    });
  }

  // Load past results and scans when this assessment is opened.
  useEffect(() => {
    if (!isTauri()) return;
    setLoading(true);
    wasActive.current = new Set();
    Promise.all([loadResults(), invoke<ScanJob[]>("list_scan_jobs", { assessmentId: assessment.id }).then(setJobs)])
      .catch((cause) => setError(String(cause)))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [assessment.id]);

  // While any scan is active, ask Rust for its live status and progress every second.
  useEffect(() => {
    if (!isTauri() || !anyActive) return;
    const timer = setInterval(() => {
      invoke<ScanJob[]>("list_scan_jobs", { assessmentId: assessment.id })
        .then(setJobs)
        .catch((cause) => setError(String(cause)));
    }, 1000);
    return () => clearInterval(timer);
  }, [anyActive, assessment.id]);

  // When a scan ends (finished, stopped or failed), its results have just been saved: show them.
  useEffect(() => {
    const active = new Set(jobs.filter(jobIsActive).map((job) => job.id));
    const ended = jobs.filter((job) => wasActive.current.has(job.id) && !active.has(job.id));
    wasActive.current = active;
    if (ended.length === 0 || !isTauri()) return;
    loadResults().catch((cause) => setError(String(cause)));
    if (ended.some((job) => job.kind === "networkRange" && job.status !== "failed")) onNetworkScanComplete?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobs]);

  // Starts a scan. Rust checks everything first and answers at once; the scan then runs in the background.
  async function startScan(command: string, request: Record<string, unknown>, notInApp: string) {
    if (!isTauri()) {
      setError(notInApp);
      return;
    }
    setError("");
    try {
      const job = await invoke<ScanJob>(command, { request });
      setJobs((current) => [job, ...current.filter((other) => other.id !== job.id)]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }

  async function controlScan(command: "pause_scan" | "resume_scan" | "cancel_scan", job: ScanJob) {
    setError("");
    try {
      await invoke(command, { jobId: job.id });
      const fresh = await invoke<ScanJob[]>("list_scan_jobs", { assessmentId: assessment.id });
      setJobs(fresh);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }

  function activeJobFor(environment: AssessmentEnvironment, target: AssessmentTarget): ScanJob | undefined {
    return jobs.find((job) => jobIsActive(job) && job.environment === environment.kind && job.target === targetLabel(target));
  }

  // Rust checks this exact saved host and port, then records the result in PostgreSQL.
  function checkTarget(environment: AssessmentEnvironment, target: AssessmentTarget, targetIndex: number) {
    return startScan("run_target_check", {
      assessmentId: assessment.id,
      environment: environment.kind,
      targetIndex,
      // Rust refuses the scan if the saved target is no longer this one.
      expectedTarget: targetLabel(target),
    }, "Run endpoint checks in the redOps desktop app.");
  }

  // Rust checks a fixed list of common TCP ports on this saved host only.
  function discoverPorts(environment: AssessmentEnvironment, targetIndex: number) {
    return startScan("discover_host_ports", {
      assessmentId: assessment.id,
      environment: environment.kind,
      targetIndex,
      expectedTarget: targetLabel(environment.targets[targetIndex]),
    }, "Run host discovery in the redOps desktop app.");
  }

  async function startNetworkDiscovery() {
    if (!rangeToConfirm || !rangePermissionConfirmed) return;
    const { environment, targetIndex } = rangeToConfirm;
    setRangeToConfirm(null);
    setRangePermissionConfirmed(false);
    // Rust checks that this is still the saved private range before connecting to anything.
    await startScan("discover_network_range", {
      assessmentId: assessment.id,
      environment: environment.kind,
      targetIndex,
      expectedTarget: targetLabel(environment.targets[targetIndex]),
      confirmed: true,
    }, "Run network discovery in the redOps desktop app.");
  }

  function addressCountFor(target: AssessmentTarget): number | null {
    const prefix = Number(target.address.split("/")[1]);
    if (!Number.isInteger(prefix) || prefix < 24 || prefix > 30) return null;
    return 2 ** (32 - prefix) - 2;
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section role="dialog" aria-modal="true" aria-labelledby="assessment-details-title" className="max-h-[92vh] w-full max-w-[720px] overflow-y-auto rounded-2xl border border-white/10 bg-[#101012] shadow-2xl shadow-black/70">
        <header className="flex items-start justify-between border-b border-white/[0.07] px-6 py-5">
          <div>
            <p className="mb-2 text-[10px] font-semibold uppercase tracking-[.2em] text-red-400">Assessment · {assessment.id.slice(0, 8)}</p>
            <h2 id="assessment-details-title" className="text-xl font-semibold tracking-tight text-white">{assessment.name}</h2>
            <p className="mt-1.5 text-sm text-zinc-500">Your saved targets, settings, and check history.</p>
          </div>
          <button onClick={onClose} className="rounded-lg p-2 text-zinc-500 hover:bg-white/[0.06] hover:text-white" aria-label="Close dialog"><X size={18} /></button>
        </header>

        <div className="space-y-6 px-6 py-5">
          <div className="rounded-xl border border-amber-500/15 bg-amber-500/[0.035] p-4">
            <p className="flex items-center gap-2 text-xs font-medium text-amber-200"><Activity size={14} /> Small discovery checks</p>
            <p className="mt-1.5 text-[11px] leading-relaxed text-zinc-500">An open port gets a short, read-only service check where supported. RedOps flags possible FTP, Telnet, and HTTP services for review; it never sends login details.</p>
          </div>

          <section>
            <div className="mb-3 flex items-center justify-between"><h3 className="text-[11px] font-semibold uppercase tracking-[.16em] text-zinc-400">Environments</h3><span className="text-[10px] text-zinc-600">{assessment.environments.length} configured</span></div>
            <div className="space-y-3">
              {assessment.environments.map((environment) => (
                <article key={environment.kind} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <div><h4 className="text-xs font-semibold text-zinc-200">{environmentLabel[environment.kind]}</h4><p className="mt-1 text-[10px] text-zinc-600">Preferred start: {triggerLabel[environment.trigger].toLowerCase()} · {environment.profile} profile</p></div>
                    <span className="rounded-full border border-white/10 px-2.5 py-1 text-[9px] uppercase tracking-wider text-zinc-500">{environment.targets.length} target{environment.targets.length === 1 ? "" : "s"}</span>
                  </div>
                  <div className="space-y-2">
                    {environment.targets.map((target, targetIndex) => {
                      const supported = target.kind !== "network" && target.port !== null;
                      const activeJob = activeJobFor(environment, target);
                      return <div key={`${target.kind}-${target.address}-${target.port}`} className="rounded-lg border border-white/[0.06] bg-black/20 px-3 py-3"><div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div><code className="text-[11px] text-zinc-300">{targetLabel(target)}</code><p className="mt-1 text-[9px] text-zinc-600">{target.kind === "network" ? "Network range" : target.kind === "localService" ? "Local service" : "Host"}</p></div>
                        <div className="flex flex-wrap gap-2">
                          {target.kind === "host" && <button disabled={!!activeJob} onClick={() => discoverPorts(environment, targetIndex)} className="inline-flex items-center justify-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[10px] font-medium text-amber-200 transition hover:bg-amber-500/[0.12] disabled:cursor-not-allowed disabled:opacity-40">
                            <Radar size={12} /> Find open ports
                          </button>}
                          {target.kind === "network" && <button disabled={!!activeJob} onClick={() => { setRangePermissionConfirmed(false); setRangeToConfirm({ environment, targetIndex }); }} className="inline-flex items-center justify-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[10px] font-medium text-amber-200 transition hover:bg-amber-500/[0.12] disabled:cursor-not-allowed disabled:opacity-40">
                            <Radar size={12} /> Scan network range
                          </button>}
                          <button disabled={!supported || !!activeJob} onClick={() => checkTarget(environment, target, targetIndex)} className="inline-flex items-center justify-center gap-2 rounded-lg border border-red-500/20 bg-red-500/[0.08] px-3 py-2 text-[10px] font-medium text-red-200 transition hover:bg-red-500/[0.14] disabled:cursor-not-allowed disabled:opacity-40">
                            <Play size={12} /> {supported ? "Check this port" : "Port check later"}
                          </button>
                        </div>
                      </div>
                      {activeJob && <ScanProgress job={activeJob} onPause={(job) => controlScan("pause_scan", job)} onResume={(job) => controlScan("resume_scan", job)} onStop={(job) => controlScan("cancel_scan", job)} />}
                      </div>;
                    })}
                  </div>
                </article>
              ))}
            </div>
          </section>

          <ScanActivity jobs={jobs} />

          <section>
            <div className="mb-3 flex items-center justify-between"><h3 className="text-[11px] font-semibold uppercase tracking-[.16em] text-zinc-400">Host discovery history</h3><span className="text-[10px] text-zinc-600">{discoveryRuns.length} saved</span></div>
            {discoveryRuns.length === 0 ? <div className="rounded-xl border border-dashed border-white/10 px-4 py-6 text-center"><Radar size={17} className="mx-auto mb-2 text-zinc-700" /><p className="text-xs text-zinc-500">No host discovery runs yet</p><p className="mt-1 text-[10px] text-zinc-700">Choose “Find open ports” on a saved host.</p></div> : (
              <div className="space-y-3">
                {discoveryRuns.map((run) => {
                  const openPorts = run.results.filter((result) => result.outcome === "open");
                  const plaintextPorts = openPorts.flatMap((result) => {
                    const name = potentialPlaintextService(result.port, result.service);
                    return name ? [`${result.port} ${name}`] : [];
                  });
                  return <article key={run.id} className="rounded-xl border border-white/[0.07] bg-black/15 p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2"><div><p className="font-mono text-[11px] text-zinc-300">{run.target}</p><p className="mt-1 text-[9px] text-zinc-600">{environmentLabel[run.environment]} · {new Date(run.createdAt * 1000).toLocaleString()}</p></div><div className="flex flex-wrap gap-1.5"><PartialBadge job={jobsById[run.id]} /><span className="rounded-full border border-white/10 px-2 py-1 text-[9px] text-zinc-500">{openPorts.length} open / {run.results.length} checked</span></div></div>
                    <p className="mt-3 text-[10px] text-zinc-500">{openPorts.length ? `Open ports: ${openPorts.map((result) => `${result.port} ${serviceLabel(result.port, result.service)}`).join(", ")}` : "No open ports found in the checked list."}</p>
                    {plaintextPorts.length > 0 && <p className="mt-2 text-[10px] leading-relaxed text-amber-300">Review possible unencrypted services: {plaintextPorts.join(", ")}. They may send information without encryption; redOps did not send credentials.</p>}
                    <details className="mt-2"><summary className="cursor-pointer text-[9px] text-zinc-600 hover:text-zinc-400">Show all port results</summary><div className="mt-2 grid grid-cols-2 gap-1.5 sm:grid-cols-3">{run.results.map((result) => <span key={result.port} className="rounded-md bg-white/[0.025] px-2 py-1.5 text-[9px] text-zinc-500"><span className="block">TCP {result.port} · {serviceLabel(result.port, result.service)} · <span className={result.outcome === "open" ? "text-emerald-300" : ""}>{portOutcomeLabel[result.outcome]}</span></span>{result.service?.evidence && <span className="mt-1 block break-words text-[8px] text-zinc-600">{result.service.evidence}</span>}</span>)}</div></details>
                  </article>;
                })}
              </div>
            )}
          </section>

          <section>
            <div className="mb-3 flex items-center justify-between"><h3 className="text-[11px] font-semibold uppercase tracking-[.16em] text-zinc-400">Network range history</h3><span className="text-[10px] text-zinc-600">{networkRuns.length} saved</span></div>
            {networkRuns.length === 0 ? <div className="rounded-xl border border-dashed border-white/10 px-4 py-6 text-center"><Radar size={17} className="mx-auto mb-2 text-zinc-700" /><p className="text-xs text-zinc-500">No network range scans yet</p><p className="mt-1 text-[10px] text-zinc-700">Save a private range and choose “Scan network range”.</p></div> : (
              <div className="space-y-3">
                {networkRuns.map((run) => {
                  const respondingHosts = run.hosts.filter((host) => host.responded);
                  const silentHosts = run.hosts.filter((host) => !host.responded);
                  return <article key={run.id} className="rounded-xl border border-white/[0.07] bg-black/15 p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2"><div><p className="font-mono text-[11px] text-zinc-300">{run.range}</p><p className="mt-1 text-[9px] text-zinc-600">{environmentLabel[run.environment]} · {new Date(run.createdAt * 1000).toLocaleString()}</p></div><div className="flex flex-wrap gap-1.5"><PartialBadge job={jobsById[run.id]} /><span className="rounded-full border border-white/10 px-2 py-1 text-[9px] text-zinc-500">{respondingHosts.length} responded / {run.addressesChecked} checked</span></div></div>
                    {respondingHosts.length === 0 ? <p className="mt-3 text-[10px] text-zinc-500">No devices replied to these port checks. Some devices may block them.</p> : <div className="mt-3 space-y-2">{respondingHosts.map((host) => {
                      const openPorts = host.results.filter((result) => result.outcome === "open");
                      const plaintextPorts = openPorts.flatMap((result) => {
                        const name = potentialPlaintextService(result.port, result.service);
                        return name ? [`${result.port} ${name}`] : [];
                      });
                      return <details key={host.address} className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2"><summary className="cursor-pointer text-[10px] text-zinc-300"><code>{host.address}</code><span className="ml-2 text-zinc-600">{openPorts.length ? `Open ports: ${openPorts.map((result) => `${result.port} ${serviceLabel(result.port, result.service)}`).join(", ")}` : "Responded; no checked ports were open"}</span></summary>{plaintextPorts.length > 0 && <p className="mt-2 text-[9px] leading-relaxed text-amber-300">Review possible unencrypted services: {plaintextPorts.join(", ")}. This scan did not send credentials.</p>}<div className="mt-2 grid grid-cols-2 gap-1.5 sm:grid-cols-3">{host.results.map((result) => <span key={result.port} className="rounded-md bg-black/30 px-2 py-1.5 text-[9px] text-zinc-500"><span className="block">TCP {result.port} · {serviceLabel(result.port, result.service)} · <span className={result.outcome === "open" ? "text-emerald-300" : ""}>{portOutcomeLabel[result.outcome]}</span></span>{result.service?.evidence && <span className="mt-1 block break-words text-[8px] text-zinc-600">{result.service.evidence}</span>}</span>)}</div></details>;
                    })}</div>}
                    {silentHosts.length > 0 && <details className="mt-3"><summary className="cursor-pointer text-[9px] text-zinc-600 hover:text-zinc-400">{silentHosts.length} address{silentHosts.length === 1 ? "" : "es"} gave no response</summary><p className="mt-1 text-[9px] text-zinc-700">This does not prove they are offline; a device may block connection attempts.</p></details>}
                  </article>;
                })}
              </div>
            )}
          </section>

          {error && <p role="alert" className="rounded-lg border border-red-500/20 bg-red-500/[0.06] px-3 py-2 text-xs text-red-300">{error}</p>}

          <section>
            <div className="mb-3 flex items-center justify-between"><h3 className="text-[11px] font-semibold uppercase tracking-[.16em] text-zinc-400">Check history</h3><span className="text-[10px] text-zinc-600">{runs.length} saved</span></div>
            {loading ? <p className="py-5 text-center text-[11px] text-zinc-600">Loading saved checks…</p> : runs.length === 0 ? <div className="rounded-xl border border-dashed border-white/10 px-4 py-7 text-center"><Clock3 size={17} className="mx-auto mb-2 text-zinc-700" /><p className="text-xs text-zinc-500">No checks yet</p><p className="mt-1 text-[10px] text-zinc-700">Run an endpoint check to start this history.</p></div> : (
              <div className="divide-y divide-white/[0.06] rounded-xl border border-white/[0.07] bg-black/15">
                {runs.map((run) => <article key={run.id} className="flex items-center justify-between gap-3 px-4 py-3"><div><p className={`text-[11px] font-medium ${resultStyle[run.outcome]}`}>{resultLabel[run.outcome]}</p><p className="mt-1 text-[9px] text-zinc-600">{environmentLabel[run.environment]} · {run.target}:{run.port}{run.outcome === "open" ? ` · ${serviceLabel(run.port, run.service)}` : ""} · {new Date(run.createdAt * 1000).toLocaleString()}</p>{run.service?.evidence && <p className="mt-1 text-[9px] text-zinc-700">{run.service.evidence}</p>}</div><span className="shrink-0 text-[9px] text-zinc-700">{run.durationMs} ms</span></article>)}
              </div>
            )}
          </section>

          <p className="flex items-center gap-2 border-t border-white/[0.06] pt-4 text-[10px] text-zinc-600"><ShieldCheck size={13} className="text-emerald-700" /> {isTauri() ? "Results are stored in your PostgreSQL database." : "Browser preview results are not saved to PostgreSQL."}</p>
        </div>
      </section>
      {rangeToConfirm && (() => {
        const target = rangeToConfirm.environment.targets[rangeToConfirm.targetIndex];
        const addressCount = target ? addressCountFor(target) : null;
        return <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/85 p-4 backdrop-blur-sm">
          <section role="dialog" aria-modal="true" aria-labelledby="range-confirm-title" className="w-full max-w-[440px] rounded-2xl border border-white/10 bg-[#141416] p-5 shadow-2xl">
            <p className="text-[10px] font-semibold uppercase tracking-[.18em] text-amber-300">Review network scan</p>
            <h3 id="range-confirm-title" className="mt-2 text-lg font-semibold text-white">Check this private range?</h3>
            <p className="mt-2 text-xs leading-relaxed text-zinc-400">Range: <code className="text-zinc-200">{target?.address}</code></p>
            <p className="mt-2 text-xs leading-relaxed text-zinc-500">RedOps first tries 4 TCP ports on up to {addressCount ?? "an unsupported number of"} addresses. It then checks the remaining ports only on devices that reply. Only private IPv4 ranges from /24 to /30 are supported. Devices that block these first checks may not be found.</p>
            <label className="mt-4 flex cursor-pointer items-start gap-2.5 rounded-lg border border-white/[0.07] bg-black/20 p-3 text-[11px] leading-relaxed text-zinc-400"><input type="checkbox" checked={rangePermissionConfirmed} onChange={(event) => setRangePermissionConfirmed(event.target.checked)} className="mt-0.5 accent-red-500" /><span>I own this range or have permission to check it.</span></label>
            <div className="mt-5 flex justify-end gap-2"><button onClick={() => { setRangeToConfirm(null); setRangePermissionConfirmed(false); }} className="rounded-lg border border-white/10 px-3 py-2 text-[10px] font-medium text-zinc-400 hover:bg-white/[0.05]">Cancel</button><button disabled={!rangePermissionConfirmed || addressCount === null} onClick={startNetworkDiscovery} className="rounded-lg bg-red-600 px-3 py-2 text-[10px] font-semibold text-white hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-40">Start scan</button></div>
          </section>
        </div>;
      })()}
    </div>
  );
}
