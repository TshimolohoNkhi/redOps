import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const tauri = vi.hoisted(() => ({ isTauri: vi.fn(), invoke: vi.fn() }));
vi.mock("@tauri-apps/api/core", () => tauri);

import AssessmentDetails from "./AssessmentDetails";
import type { Assessment, ScanJob } from "../types";

const assessment: Assessment = {
  id: "a1",
  name: "Office",
  status: "draft",
  authorizationConfirmed: true,
  environments: [{
    kind: "development",
    trigger: "manual",
    profile: "focused",
    targets: [
      { kind: "host", address: "host.local", port: null },
      { kind: "network", address: "192.168.1.0/30", port: null },
    ],
  }],
};

const job = (over: Partial<ScanJob> = {}): ScanJob => ({
  id: "j1",
  assessmentId: "a1",
  kind: "hostPorts",
  environment: "development",
  target: "host.local",
  status: "running",
  progressDone: 4,
  progressTotal: 13,
  partial: false,
  reason: null,
  startedAt: 1_700_000_000,
  endedAt: null,
  ...over,
});

// Answers every command the screen sends; `jobs` is what list_scan_jobs returns.
function backend(jobs: () => ScanJob[], extra: Record<string, unknown> = {}) {
  tauri.invoke.mockImplementation(async (command: string) => {
    if (command in extra) return extra[command];
    if (command === "list_scan_jobs") return jobs();
    if (command.startsWith("list_")) return [];
    return undefined;
  });
}

const calls = (command: string) => tauri.invoke.mock.calls.filter(([name]) => name === command);

beforeEach(() => {
  tauri.isTauri.mockReset().mockReturnValue(true);
  tauri.invoke.mockReset();
});

describe("a scan in progress", () => {
  it("shows its state and progress, and lets the user pause or stop it", async () => {
    backend(() => [job()]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);

    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(screen.getByText(/4 of 13 checks/)).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "31");
    expect(screen.getByRole("button", { name: /Pause/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Stop/ })).toBeInTheDocument();
  });

  it("stops the scan when Stop is pressed, naming exactly that scan", async () => {
    backend(() => [job()]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Stop/ }));
    expect(tauri.invoke).toHaveBeenCalledWith("cancel_scan", { jobId: "j1" });
  });

  it("pauses, and a paused scan offers Resume and says nothing new is sent", async () => {
    let current = job();
    backend(() => [current]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Pause/ }));
    expect(tauri.invoke).toHaveBeenCalledWith("pause_scan", { jobId: "j1" });

    current = job({ status: "paused" });
    await userEvent.click(await screen.findByRole("button", { name: /Resume/ }));
    expect(tauri.invoke).toHaveBeenCalledWith("resume_scan", { jobId: "j1" });
    expect(screen.getByText("Paused")).toBeInTheDocument();
    expect(screen.getByText(/no new connections are made/i)).toBeInTheDocument();
  });

  it("shows 'Stopping…' without controls while a stopped scan is saving", async () => {
    backend(() => [job({ reason: "Stopping" })]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("Stopping…")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Stop$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Pause/ })).not.toBeInTheDocument();
  });

  it("shows a scan running on another machine, with no controls that could not work here", async () => {
    backend(() => [job({ remote: true })]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(screen.getByText(/Started on another machine/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Pause/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Stop/ })).not.toBeInTheDocument();
    // It still blocks a second scan of that target from this screen.
    expect(screen.getByRole("button", { name: /Find open ports/ })).toBeDisabled();
  });

  it("blocks a second scan on the same target but not on another one", async () => {
    backend(() => [job()]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    await screen.findByText("Running");
    expect(screen.getByRole("button", { name: /Find open ports/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Scan network range/ })).toBeEnabled();
  });

  it("follows the scan until it ends, then shows the saved result", async () => {
    let current = [job()];
    backend(() => current);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    await screen.findByText("Running");
    const loadsBefore = calls("list_discovery_runs").length;

    current = [job({ status: "completed", progressDone: 13, partial: false, endedAt: 1_700_000_060 })];
    await waitFor(() => expect(screen.getByText("Completed")).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
    // The results saved at the end are loaded.
    await waitFor(() => expect(calls("list_discovery_runs").length).toBeGreaterThan(loadsBefore));
  });
});

describe("how a scan ended", () => {
  it("a stopped scan is marked partial, never completed", async () => {
    backend(() => [job({ status: "cancelled", partial: true, reason: "Stopped by the user", progressDone: 4, endedAt: 1_700_000_030 })]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("Stopped · partial")).toBeInTheDocument();
    expect(screen.getByText(/did not make every check/)).toBeInTheDocument();
    expect(screen.getByText(/4 of 13 checks made/)).toBeInTheDocument();
    expect(screen.queryByText("Completed")).not.toBeInTheDocument();
  });

  it("a failed scan shows why, and is not shown as stopped or completed", async () => {
    backend(() => [job({ status: "failed", reason: "redOps closed while this scan was running. No results were kept", endedAt: 1_700_000_030 })]);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("Failed")).toBeInTheDocument();
    expect(screen.getByText(/redOps closed while this scan was running/)).toBeInTheDocument();
    expect(screen.queryByText("Stopped · partial")).not.toBeInTheDocument();
    expect(screen.queryByText("Completed")).not.toBeInTheDocument();
  });

  it("marks the saved results of a stopped host scan as partial", async () => {
    const run = { id: "j1", assessmentId: "a1", environment: "development", target: "host.local", results: [{ port: 22, outcome: "open", durationMs: 3, service: null }], createdAt: 1_700_000_020, approvedScope: null };
    backend(() => [job({ status: "cancelled", partial: true, reason: "Stopped by the user", endedAt: 1_700_000_030 })], { list_discovery_runs: [run] });
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("Partial · stopped early")).toBeInTheDocument();
  });

  it("leaves results from before scans were tracked unmarked", async () => {
    const run = { id: "old", assessmentId: "a1", environment: "development", target: "host.local", results: [], createdAt: 1_600_000_000, approvedScope: null };
    backend(() => [], { list_discovery_runs: [run] });
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    expect(await screen.findByText("0 open / 0 checked")).toBeInTheDocument();
    expect(screen.queryByText(/Partial/)).not.toBeInTheDocument();
  });
});

describe("starting a scan", () => {
  it("starts it in the background and shows it running at once", async () => {
    let current: ScanJob[] = [];
    backend(() => current, { discover_host_ports: job({ progressDone: 0, progressTotal: 0 }) });
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    const start = await screen.findByRole("button", { name: /Find open ports/ });

    current = [job({ progressDone: 0, progressTotal: 0 })];
    await userEvent.click(start);

    expect(tauri.invoke).toHaveBeenCalledWith("discover_host_ports", {
      request: { assessmentId: "a1", environment: "development", targetIndex: 0, expectedTarget: "host.local" },
    });
    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(screen.getByText(/starting…/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Find open ports/ })).toBeDisabled();
  });

  it("shows Rust's refusal, for example a scan already running", async () => {
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "discover_host_ports") throw "A scan is already running on this target. Stop it or wait for it to finish";
      return command.startsWith("list_") ? [] : undefined;
    });
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Find open ports/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already running");
  });

  it("lists the scan activity section even before any scan", async () => {
    backend(() => []);
    render(<AssessmentDetails assessment={assessment} onClose={() => {}} />);
    const section = (await screen.findByText("Scan activity")).closest("section")!;
    expect(within(section).getByText(/will be listed here/)).toBeInTheDocument();
  });
});
