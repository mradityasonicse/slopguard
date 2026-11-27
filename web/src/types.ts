export type Ecosystem = "pypi" | "npm";
export type Severity = "critical" | "high" | "medium" | "low" | "safe";

export interface SignalHit {
  code: string;
  title: string;
  weight: number;
  detail: string;
}

export interface HookFinding {
  file: string;
  line: number;
  category: string;
  snippet: string;
  weight: number;
}

export interface PackageReport {
  name: string;
  ecosystem: Ecosystem;
  source: string;
  spec: string;
  score: number;
  severity: Severity;
  blocked: boolean;
  signals: SignalHit[];
  hook_findings: HookFinding[];
  typosquat_target: string | null;
  age_days: number | null;
  weekly_downloads: number | null;
  repository_url: string | null;
  latest_version: string | null;
  allowlisted: boolean;
}

export interface ScanSummary {
  target: string;
  total_packages: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  safe_count: number;
  blocked: boolean;
  fail_on: Severity;
  reports: PackageReport[];
}
