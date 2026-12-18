import { Pause, Play, Square } from "lucide-react";
import type { ScanJob } from "../types";
import { environmentLabel, isStopping, jobIsActive, scanKindLabel } from "../types";

type Controls = { onPause: (job: ScanJob) => void; onResume: (job: ScanJob) => void; onStop: (job: ScanJob) => void };

const button = "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[10px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40";

// Shown under a target while its scan is running or paused.
export function ScanProgress({ job, onPause, onResume, onStop }: { job: ScanJob } & Controls) {
  const stopping = isStopping(job);
  const known = job.progressTotal > 0;
  const percent = known ? Math.min(100, Math.round((job.progressDone / job.progressTotal) * 100)) : 0;
  const state = stopping ? "Stopping…" : job.status === "paused" ? "Paused" : job.status === "queued" ? "Waiting to start" : "Running";
  return (
    <div className="mt-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2.5" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[10px] text-zinc-400">
          <span className={`font-semibold ${job.status === "paused" ? "text-amber-300" : "text-emerald-300"}`}>{state}</span>
          <span className="ml-2 text-zinc-600">{scanKindLabel[job.kind]} · {known ? `${job.progressDone} of ${job.progressTotal} checks` : "starting…"}</span>
        </p>
        {!stopping && !job.remote && (
          <div className="flex gap-2">
            {job.status === "paused"
              ? <button onClick={() => onResume(job)} className={`${button} border-emerald-500/20 bg-emerald-500/[0.07] text-emerald-200 hover:bg-emerald-500/[0.14]`}><Play size={11} /> Resume</button>
              : <button onClick={() => onPause(job)} className={`${button} border-white/10 text-zinc-300 hover:bg-white/[0.06]`}><Pause size={11} /> Pause</button>}
            <button onClick={() => onStop(job)} className={`${button} border-red-500/20 bg-red-500/[0.08] text-red-200 hover:bg-red-500/[0.15]`}><Square size={11} /> Stop</button>
          </div>
        )}
      </div>
      <div role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="mt-2 h-1 overflow-hidden rounded-full bg-white/[0.06]">
        <div className={`h-full rounded-full transition-all ${job.status === "paused" ? "bg-amber-400" : "bg-emerald-400"}`} style={{ width: `${percent}%` }} />
      </div>
      {job.remote && <p className="mt-1.5 text-[9px] text-amber-300/80">Started on another machine. It can only be paused or stopped there.</p>}
      {job.status === "paused" && !job.remote && <p className="mt-1.5 text-[9px] text-zinc-600">Paused: no new connections are made until you resume.</p>}
    </div>
  );
}

const endedStyle = {
  completed: { label: "Completed", style: "border-emerald-500/25 text-emerald-300" },
  failed: { label: "Failed", style: "border-red-500/25 text-red-300" },
  cancelled: { label: "Stopped · partial", style: "border-amber-500/25 text-amber-300" },
} as const;

// Every finished scan, with an ending that says honestly how it ended.
export function ScanActivity({ jobs }: { jobs: ScanJob[] }) {
  const ended = jobs.filter((job) => !jobIsActive(job));
  return (
    <section>
      <div className="mb-3 flex items-center justify-between"><h3 className="text-[11px] font-semibold uppercase tracking-[.16em] text-zinc-400">Scan activity</h3><span className="text-[10px] text-zinc-600">{ended.length} finished</span></div>
      {ended.length === 0
        ? <p className="rounded-xl border border-dashed border-white/10 px-4 py-5 text-center text-[11px] text-zinc-600">Scans you start, stop or that fail will be listed here.</p>
        : <div className="divide-y divide-white/[0.06] rounded-xl border border-white/[0.07] bg-black/15">
          {ended.map((job) => {
            const ending = endedStyle[job.status as keyof typeof endedStyle];
            return <article key={job.id} className="px-4 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[11px] text-zinc-300">{scanKindLabel[job.kind]} · <code className="text-zinc-400">{job.target}</code></p>
                <span className={`rounded-full border px-2 py-0.5 text-[9px] font-medium ${ending.style}`}>{ending.label}</span>
              </div>
              <p className="mt-1 text-[9px] text-zinc-600">{environmentLabel[job.environment]} · started {new Date(job.startedAt * 1000).toLocaleString()}{job.endedAt ? ` · ended ${new Date(job.endedAt * 1000).toLocaleTimeString()}` : ""} · {job.progressDone} of {job.progressTotal} checks made</p>
              {job.reason && <p className={`mt-1 text-[10px] ${job.status === "failed" ? "text-red-300" : "text-zinc-500"}`}>{job.reason}</p>}
              {job.partial && <p className="mt-1 text-[10px] text-amber-300">Partial: this scan did not make every check, so its results are not a full validation.</p>}
            </article>;
          })}
        </div>}
    </section>
  );
}

// Marks a saved result that came from a scan that was stopped early.
export function PartialBadge({ job }: { job: ScanJob | undefined }) {
  if (!job?.partial) return null;
  return <span className="rounded-full border border-amber-500/25 px-2 py-1 text-[9px] font-medium text-amber-300">Partial · stopped early</span>;
}
