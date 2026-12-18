// These types match the data Rust sends to and receives from the screen.
export type EnvironmentKind = "development" | "staging";
export type TargetKind = "localService" | "host" | "network";
export type ScanTrigger = "manual" | "onChange" | "onCommit" | "onPush" | "daily";
export type ScanProfile = "focused" | "full";
export type AssessmentStatus = "draft" | "planned" | "completed";

export type AssessmentTarget = {
  kind: TargetKind;
  address: string;
  port: number | null;
};

export type AssessmentEnvironment = {
  kind: EnvironmentKind;
  targets: AssessmentTarget[];
  trigger: ScanTrigger;
  profile: ScanProfile;
};

// One assessment is a project. It can have Development and Staging settings.
export type Assessment = {
  id: string;
  name: string;
  environments: AssessmentEnvironment[];
  status: AssessmentStatus;
  authorizationConfirmed: boolean;
};

// This is the information the screen sends to the Rust create command.
export type CreateAssessmentRequest = Omit<Assessment, "id" | "status">;

export type ServiceIdentification = {
  name: string;
  evidence: string;
};

// What was approved for a run: the saved target, the exact addresses it could
// connect to, and the limits that applied. Runs saved earlier have none.
export type ApprovedScope = {
  version: number;
  scanKind: "singlePort" | "hostPorts" | "networkRange";
  target: string;
  port: number | null;
  addresses: string[];
  limits: {
    maxAddresses: number;
    maxRequests: number;
    maxParallel: number;
    connectTimeoutMs: number;
    maxRunSeconds: number;
  };
  approvedAt: number;
};

export type ScanRun = {
  id: string;
  assessmentId: string;
  environment: EnvironmentKind;
  target: string;
  port: number;
  outcome: "open" | "closed" | "timedOut" | "unreachable";
  durationMs: number;
  service: ServiceIdentification | null;
  createdAt: number;  approvedScope?: ApprovedScope | null;
};

export type DiscoveredPort = {
  port: number;
  outcome: "open" | "closed" | "timedOut" | "unreachable";
  durationMs: number;
  service: ServiceIdentification | null;
};

export type HostDiscoveryRun = {
  id: string;
  assessmentId: string;
  environment: EnvironmentKind;
  target: string;
  results: DiscoveredPort[];
  createdAt: number;  approvedScope?: ApprovedScope | null;
};

export type DiscoveredHost = {
  address: string;
  responded: boolean;
  results: DiscoveredPort[];
};

export type NetworkDiscoveryRun = {
  id: string;
  assessmentId: string;
  environment: EnvironmentKind;
  range: string;
  addressesChecked: number;
  hosts: DiscoveredHost[];
  createdAt: number;  approvedScope?: ApprovedScope | null;
};

export const environmentLabel: Record<EnvironmentKind, string> = {
  development: "Development",
  staging: "Staging",
};

export const triggerLabel: Record<ScanTrigger, string> = {
  manual: "Manual",
  onChange: "After each change",
  onCommit: "After each commit",
  onPush: "After each push",
  daily: "Daily",
};

export function targetLabel(target: AssessmentTarget): string {
  if (target.kind === "network") return target.address;
  return target.port ? `${target.address}:${target.port}` : target.address;
}

// These are common defaults for ports, not proof of the software running there.
export function likelyServiceForPort(port: number): string {
  const commonServices: Record<number, string> = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP alternate",
  };
  return commonServices[port] ?? "Unknown service";
}

// Show the server's reply when we got one; otherwise make clear this is a guess.
export function serviceLabel(port: number, service: ServiceIdentification | null): string {
  return service?.name ?? `Likely ${likelyServiceForPort(port)}`;
}

// Mark common plain-text services as something the operator should review.
export function potentialPlaintextService(
  port: number,
  service: ServiceIdentification | null,
): string | null {
  const name = service?.name ?? likelyServiceForPort(port);
  return ["FTP", "Telnet", "HTTP"].includes(name)
    ? service?.name ?? `Likely ${name}`
    : null;
}

// How one scan attempt is going, or how it ended. A stopped or failed scan is
// never "completed", and a stopped scan's results are marked partial.
export type JobStatus = "queued" | "running" | "paused" | "completed" | "failed" | "cancelled";

export type ScanJob = {
  id: string;
  assessmentId: string;
  kind: "singlePort" | "hostPorts" | "networkRange";
  environment: EnvironmentKind;
  target: string;
  status: JobStatus;
  progressDone: number;
  progressTotal: number;
  partial: boolean;
  reason: string | null;
  startedAt: number;
  endedAt: number | null;
  // True when the scan is running on another machine that shares this database.
  // This machine can show it but cannot pause or stop it.
  remote?: boolean;
};

export const jobIsActive = (job: Pick<ScanJob, "status">): boolean =>
  job.status === "queued" || job.status === "running" || job.status === "paused";

// Rust sets this reason on a scan that was told to stop but is still saving.
export const isStopping = (job: ScanJob): boolean => jobIsActive(job) && job.reason === "Stopping";

export const scanKindLabel: Record<ScanJob["kind"], string> = {
  singlePort: "Port check",
  hostPorts: "Port discovery",
  networkRange: "Network range scan",
};
