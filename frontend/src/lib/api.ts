export type EngineResult = { engine_id: string; engine_version: string; artifact_version: string | null; status: string; elapsed_ms: number; evidence: unknown[]; informational_only?: boolean; risk_signal?: string | null; score?: number | null; threshold?: number | null; profile?: string; model_id?: string; pe_scope?: string };
type ScriptAnalysis = {
  encoding: string; method: 'lexical' | 'python_ast'; bytes_inspected: number; lines_inspected: number;
  truncated: boolean; imports?: number; functions?: number; calls?: number;
  features: { line: number; category: string }[];
};
export type FileAnalysis = { version: string; file_type: string; recognition: string; pe_valid: boolean; scope: string; inspected_bytes: number; observations: unknown[]; review_signals: string[]; limitations: string[] };
export type ArchiveCoverage = { status: string; format: string; visited_entries: number; expanded_bytes: number; child_alert_count: number; child_review_count: number; members: { path: string; sha256: string; size_bytes: number; file_type: string; verdict: string; review_signals: string[]; engines: Record<string, { status: string; evidence: string[]; reason?: string | null }> }[]; gaps: { path: string; reason: string }[] };
export type ScanReport = { archive_coverage?: ArchiveCoverage; scan_coverage?: { byte_engines: string; incomplete_engines: string[]; container_members: string }; file_analysis?: FileAnalysis; review_required?: boolean; scan_policy_version?: string; sha256: string; size_bytes: number; file_format?: 'pdf' | 'other'; format_hint?: string; script_analysis?: ScriptAnalysis; review_signals?: string[]; verdict: string; cached: boolean; engines: Record<string, EngineResult>; fusion?: { policy_id: string; positive_engines?: string[]; abstained_engines: string[] } };
export type TaskFile = { name: string; size_bytes: number; status: string; report: ScanReport | null; error: string | null; elapsed_ms?: number; duplicate_of?: number; verdict?: string | null };
export type ScanTask = { id: string; status: string; created_at: string; updated_at?: string; deadline_at?: string; service_release?: string | null; error?: string | null; total: number; finished: number; persistent: boolean; cancel_requested: boolean; files: TaskFile[] };
export type TaskList = { tasks: ScanTask[]; persistent: boolean };
export type Inventory = { service_release: string | null; fusion_policy: string; hash_reference_count: number; engines: { id: string; status: string; reason?: string | null; artifact_version: string | null; engine_version: string | null }[]; task_limits: { include_other?: boolean; max_file_bytes: number; max_files: number; max_task_bytes: number; persistent: boolean; cancellation?: string; file_timeout_seconds?: number; task_deadline_seconds?: number; memory_bytes?: number }; rules: { count: number; entries: { rule_id: string; version: string; source: string; scope: string; confidence: string; rule_origin?: string | null; rule_kind?: string | null }[] }; ml: null | { artifact_version: string; profile: string; assets_valid: boolean; models: Record<string, { version: string; scope: string[]; threshold: number; threshold_source: string }>; routing: Record<string, string>; model_version: string | null; scope: string[] | null; threshold: number | null; feature_dim: number | null; feature_implementation: string | null } };
export type ScanCosts = { n: number; p50_ms: number | null; p95_ms: number | null };
export type RuntimeStatistics = { generated_at: string; persistent: boolean; task_count: number; file_count: number; pending: number; reserved_bytes: number; task_statuses: Record<string, number>; file_statuses: Record<string, number>; accuracy: { available: boolean; reason: string }; recent: { limit: number; files: number; reports: number; distinct_report_sha256: number; cached_reports: number; file_wall: ScanCosts; engines: Record<string, { statuses: Record<string, number>; abstentions: number; cost: ScanCosts }> } };

export const engines = [
  { id: 'sha256', name: 'SHA-256', short: 'SHA', kind: '精确哈希' },
  { id: 'fuzzy', name: 'TLSH / SSDeep', short: 'FZ', kind: '相似性匹配' },
  { id: 'yara_x', name: 'YARA-X', short: 'YR', kind: '规则证据' },
  { id: 'clamav', name: 'ClamAV', short: 'AV', kind: '特征库检测' },
  { id: 'lightgbm', name: 'LightGBM', short: 'ML', kind: 'PE 静态模型' },
] as const;

export const statusText: Record<string, string> = {
  queued: '排队中', running: '扫描中', cancelling: '正在取消', cancelled: '已取消', completed: '已完成',
  completed_with_errors: '部分失败', error: '检测失败', timeout: '超时（弃权）', unavailable: '不可用（弃权）',
  not_applicable: '不适用（弃权）', no_match: '未命中', matched: '命中证据', malicious: '恶意', suspicious: '需复核',
  benign: '良性参考', undetermined: '未定', interrupted: '中断 · 需重提交', timed_out: '超时 · 无结论', failed: '失败 · 无结论',
  ready: '就绪',
};

export type Tone = 'critical' | 'review' | 'ok' | 'info' | 'abstain';
export function tone(status?: string | null): Tone {
  if (status === 'malicious') return 'critical';
  if (status === 'suspicious' || status === 'matched') return 'review';
  if (status === 'benign' || status === 'ready' || status === 'completed') return 'ok';
  if (status === 'undetermined' || status === 'no_match' || status === 'running' || status === 'queued') return 'info';
  return 'abstain';
}

export const terminal = (status?: string) => ['completed', 'completed_with_errors', 'cancelled', 'interrupted', 'timed_out', 'failed'].includes(status ?? '');
export const bytesText = (bytes: number) => bytes < 1024 ? `${bytes} B` : bytes < 1024 ** 2 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 ** 2).toFixed(2)} MB`;
export const msText = (value: number | null | undefined) => value == null ? '—' : `${value.toLocaleString('zh-CN', { maximumFractionDigits: 1 })} ms`;
/** Headline durations: seconds once milliseconds stop being readable. Tables keep msText so columns share one unit. */
export const durationParts = (value: number | null | undefined): [string, string] => value == null ? ['—', ''] : value >= 1000 ? [(value / 1000).toFixed(2), 's'] : [value.toFixed(value < 10 ? 1 : 0), 'ms'];
export const timeText = (iso: string) => new Date(iso).toLocaleString('zh-CN', { hour12: false });
export const reportHref = (task: string, file: number) => `/report/?task=${task}&file=${file}`;

/** One piece of evidence that made an engine raise a risk signal. */
export type Source = { engine: string; label: string; detail: string };

export function evidenceSources(report: ScanReport): Source[] {
  const out: Source[] = [];
  for (const [engine, result] of Object.entries(report.engines)) {
    if (!result.risk_signal) continue;
    for (const raw of result.evidence) {
      const item = (raw ?? {}) as Record<string, unknown>;
      if (engine === 'yara_x' && item.informational === true) continue;
      const text = (key: string) => typeof item[key] === 'string' ? item[key] as string : undefined;
      if (engine === 'sha256') out.push({ engine, label: text('family') ?? '参考哈希', detail: text('source') ?? '' });
      else if (engine === 'fuzzy') out.push({ engine, label: `${text('method') ?? 'fuzzy'} ${item.distance ?? item.similarity ?? ''}`.trim(), detail: text('source') ?? '' });
      else if (engine === 'yara_x') out.push({ engine, label: text('rule_id') ?? 'YARA 规则', detail: text('source') ?? '' });
      else if (engine === 'clamav') out.push({ engine, label: text('signature') ?? 'ClamAV 签名', detail: result.artifact_version ?? '' });
    }
    if (engine === 'lightgbm' && result.score != null) out.push({ engine, label: `score ${result.score.toFixed(3)}`, detail: `${result.model_id ?? 'model'} · 阈值 ${result.threshold ?? '—'}` });
  }
  return out;
}

export class ApiError extends Error { constructor(public status: number, message: string) { super(message); } }

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  try {
    const response = await fetch(path, { ...options, credentials: 'same-origin', cache: 'no-store', signal: options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(60000) });
    const body = await response.json();
    if (!response.ok) throw new ApiError(response.status, typeof body.detail === 'string' ? body.detail : `服务返回 ${response.status}`);
    return body as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(0, '本地服务未响应或连接超时。请检查服务后重试；提交响应丢失时先核对历史，避免重复提交。');
  }
}

export async function encodeFiles(files: File[]) {
  const result = [];
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
    result.push({ name: file.name, content_base64: btoa(binary) });
  }
  return { files: result };
}
