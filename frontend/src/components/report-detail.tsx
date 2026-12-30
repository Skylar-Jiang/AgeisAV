'use client';
import { useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { ArrowLeft, ChevronRight, Copy, Download, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { bytesText, durationParts, engines, evidenceSources, msText, ScanTask, statusText, tone } from '@/lib/api';
import { BehaviorSummary, behaviorStatus } from '@/lib/behavior';
import { useApi } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';
import { ScoreGauge } from './charts';
import { SourceMap } from './source-map';

const back = <a href="/" className="btn"><ArrowLeft/>返回工作台</a>;

const featureNames: Record<string, string> = {
  decode: '解码', network: '网络访问', process: '进程调用', registry: '注册表访问',
  dynamic_eval: '动态求值', file_write: '文件写入',
};

export function ReportDetail() {
  const parameters = useSearchParams();
  const id = parameters.get('task') ?? '';
  const index = Number(parameters.get('file') ?? '0');
  const valid = /^[a-f0-9]{32}$/.test(id);
  const resource = useApi<ScanTask>(valid ? `/v1/tasks/${id}` : null, 1000);
  const file = resource.data && Number.isInteger(index) && index >= 0 ? resource.data.files[index] : undefined;
  const report = file?.report ?? null;
  const behavior = useApi<{ reports: BehaviorSummary[] }>(report ? `/v1/behavior?sha256=${report.sha256}` : null);
  const [notice, setNotice] = useState('');

  if (!valid) return <Shell view="report" title="检测报告" actions={back}><div className="card empty"><h3>选择一份检测报告</h3><p>从工作台或任务列表中打开文件详情。</p></div></Shell>;
  if (resource.status === 'unauthorized') return <Shell view="report" title="检测报告"><AccessGate onConnected={resource.reload}/></Shell>;
  if (!resource.data) return <Shell view="report" title={resource.status === 'error' ? '报告暂不可用' : '正在读取报告…'} actions={back}>{resource.status === 'error' ? <ErrorBar message={resource.error} onRetry={resource.reload}/> : <div className="skeleton" style={{ height: 320 }}/>}</Shell>;
  if (!file) return <Shell view="report" title="没有这个文件的报告" actions={back}><div className="card empty"><p>请返回任务列表重新选择文件。</p></div></Shell>;

  function download() {
    const blob = new Blob([JSON.stringify({ data_origin: 'local_api', task_id: id, file, final_evaluation: false }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob), anchor = document.createElement('a');
    anchor.href = url; anchor.download = 'aegisav-report.json'; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 0);
  }
  const actions = <div className="top-actions">{back}{report && <button className="btn" onClick={download}><Download/>导出 JSON</button>}</div>;
  const subtitle = `${bytesText(file.size_bytes)} · ${statusText[file.status] ?? file.status}${file.elapsed_ms != null ? ' · 扫描用时 ' + durationParts(file.elapsed_ms).join(' ') : ''}`;

  if (!report) return <Shell view="report" title={file.name} subtitle={subtitle} actions={actions}>
    <div className="card empty" role="status"><h3>{statusText[file.status] ?? file.status}</h3><p>{file.status === 'interrupted' ? '服务重启后上传字节已丢失，请重新提交该文件。' : file.status === 'timed_out' ? '扫描进程超过截止时间并已终止，此文件没有检测结论。' : file.error ?? '等待服务完成当前文件；尚未返回报告，不计为阴性。'}</p><p>未获得检测报告，不能据此判断文件安全。</p></div>
  </Shell>;

  const verdictTone = tone(report.verdict);
  const VerdictIcon = verdictTone === 'critical' || verdictTone === 'review' ? ShieldAlert : verdictTone === 'ok' ? ShieldCheck : ShieldQuestion;
  const ml = report.engines.lightgbm;
  const script = report.script_analysis;
  const sources = evidenceSources(report);
  const yaraHints = (report.engines.yara_x?.evidence ?? []).flatMap(raw => {
    const item = raw as { informational?: boolean; rule_id?: string } | null;
    return item?.informational === true && typeof item.rule_id === 'string' ? [item.rule_id] : [];
  });
  const nodes = engines.map(engine => {
    const result = report.engines[engine.id];
    const abstained = !result || !['matched', 'no_match'].includes(result.status);
    return { id: engine.id, state: result?.risk_signal ? 'hit' as const : abstained ? 'abstain' as const : 'clear' as const, caption: result?.informational_only ? '仅提示' : result ? statusText[result.status] ?? result.status : '未返回' };
  });

  return <Shell view="report" title={file.name} subtitle={subtitle} actions={actions}>
    {resource.status === 'error' && <ErrorBar message={'连接中断，显示上次返回的报告。' + resource.error} onRetry={resource.reload}/>}
    <div className="grid">
      <div className="span-5 stack">
        <section className="card" data-tint={verdictTone === 'critical' || verdictTone === 'review' ? 'amber' : 'violet'}>
          <div className="verdict" data-tone={verdictTone}><div className="verdict-mark"><VerdictIcon aria-hidden="true"/></div><div><h2>{statusText[report.verdict] ?? report.verdict}</h2><p className="card-sub">{report.fusion?.positive_engines?.length ? `${report.fusion.positive_engines.length} 个引擎产生风险信号` : '没有引擎产生风险信号'} · {report.cached ? '缓存复用' : '本次计算'}</p></div></div>
          <div className="hash"><span className="card-sub" style={{ margin: 0 }}>SHA-256</span><code translate="no">{report.sha256}</code><button className="btn btn-ghost btn-icon" aria-label="复制 SHA-256" onClick={async () => { try { await navigator.clipboard.writeText(report.sha256); setNotice('SHA-256 已复制'); } catch { setNotice('剪贴板不可用，请手动复制。'); } }}><Copy/></button></div>
          {report.file_format === 'other' && report.format_hint &&
            <p className="notice">格式提示 · {report.format_hint.toUpperCase()}（根据文件结构或文本特征推测，不参与恶意判定）</p>}
          {report.review_signals?.includes('encoded_standalone_script_eval') &&
            <p className="notice">此脚本含密集十六进制转义、字符转换和多处动态求值标记。请复核脚本来源。此提示不参与恶意判定。</p>}
          {report.review_signals?.includes('rar_executable_and_shortcut') &&
            <p className="notice">RAR 文件目录中同时存在可执行文件和互联网快捷方式。请核实来源。此提示仅依据文件头，不参与恶意判定。</p>}
          {report.review_signals?.includes('pdf_prominent_external_link') &&
            <p className="notice">此 PDF 含大面积外部链接，目标主机与后续多份文档链接不同。请核实来源后再点击。此提示不参与恶意判定。</p>}
          {report.review_signals?.includes('prefilled_email_password_post_absolute_url') &&
            <p className="notice">此 HTML 表单已预填邮箱，并要求输入密码。请核实页面来源和提交地址。该提示不参与恶意判定。</p>}
          {report.review_signals?.includes('encoded_inline_script_eval') &&
            <p className="notice">同一段内嵌脚本含密集十六进制转义、字符转换和多处动态求值标记。请复核页面来源。此提示不参与恶意判定。</p>}
          {yaraHints.length > 0 && <div className="notice">
            <strong>YARA 静态特征提示 · 仅供参考</strong>
            <ul>{yaraHints.map(id => <li key={id}><code className="mono">{id}</code></li>)}</ul>
            这些特征也可能出现在正常软件中，不参与恶意判定。
          </div>}
          <p className="notice" role="status">{notice || '只有经审定来源的精确哈希命中才直接支持「恶意 / 良性」；其他告警只产生「需复核」。'}</p>
        </section>

        <section className="card">
          <div className="card-head"><div><h2>模型风险仪表</h2><p className="card-sub">LightGBM · EMBER2024 静态特征</p></div><Chip tone={tone(ml?.status)}>{ml ? statusText[ml.status] ?? ml.status : '未配置'}</Chip></div>
          <div className="gauge"><ScoreGauge score={ml?.score ?? null} threshold={ml?.threshold ?? null}/>
            <dl className="gauge-side"><dt>冻结阈值</dt><dd title={ml?.threshold == null ? undefined : String(ml.threshold)}>{ml?.threshold == null ? '—' : Number(ml.threshold.toFixed(4))}</dd><dt>模型配置</dt><dd className="small">{ml?.model_id ?? ml?.profile ?? '—'}</dd></dl></div>
          <p className="notice">{report.file_format === 'other' ? '通用静态扫描使用哈希、YARA-X 和 ClamAV。PE 模型不适用，压缩包内文件的覆盖取决于引擎。'
            : report.file_format === 'pdf' ? 'EMBER2024 模型仅适用于 PE。PDF 的结论来自适用引擎。' : '分数不是校准后的恶意概率；模型弃权时以其他引擎证据为准。'}</p>
        </section>

        <section className="card">
          <div className="card-head"><h2>文件与策略</h2></div>
          <dl className="meta"><div><dt>文件大小</dt><dd>{bytesText(report.size_bytes)}</dd></div><div><dt>文件类型</dt><dd>{report.file_analysis?.file_type ?? report.format_hint ?? report.file_format ?? "—"}</dd></div><div><dt>融合策略</dt><dd>{report.fusion?.policy_id ?? '—'}</dd></div><div><dt>弃权引擎</dt><dd>{report.fusion?.abstained_engines.map(e => engines.find(x => x.id === e)?.name ?? e).join('、') || '无'}</dd></div><div><dt>PE 架构范围</dt><dd>{ml?.pe_scope ?? '—'}</dd></div>{file.duplicate_of != null && <div><dt>任务内去重</dt><dd>复用第 {file.duplicate_of + 1} 个文件</dd></div>}<div><dt>独立标签</dt><dd>未知（无独立真值）</dd></div></dl>
        </section>
        <section className="card">
          <div className="card-head"><div><h2>离线行为证据</h2><p className="card-sub">独立于静态裁决，仅按日志声明的精确 SHA-256 关联</p></div><a className="btn" href={`/behavior/?task=${id}&file=${index}`}>导入日志</a></div>
          {behavior.status === 'loading' ? <p className="card-sub">正在查询…</p> : behavior.data?.reports.length ? behavior.data.reports.map(row => <a key={row.id} className="insight" href={'/behavior/?report=' + row.id}><strong>{behaviorStatus[row.status] ?? row.status}</strong><span className="card-sub">{new Date(row.created_at).toLocaleString('zh-CN')}</span></a>) : <p className="card-sub">{behavior.status === 'error' ? '行为报告不可用，不计作阴性。' : '没有关联的行为日志（not_observed），不能判定行为安全。'}</p>}
        </section>
        {report.scan_coverage && <section className="card">
          <div className="card-head"><h2>检测覆盖状态</h2></div>
          <p className="notice">字节检测：{report.scan_coverage.byte_engines} · 归档成员：{report.scan_coverage.container_members}</p>
          {report.scan_coverage.incomplete_engines.length > 0 && <p className="notice">未完成：{report.scan_coverage.incomplete_engines.join('、')}</p>}
          {report.archive_coverage && <><p className="card-sub">已访问 {report.archive_coverage.visited_entries} 项 · 内部告警 {report.archive_coverage.child_alert_count} · 特征待复核 {report.archive_coverage.child_review_count}</p>
          <details><summary>归档内部成员及检测证据</summary><pre>{JSON.stringify(report.archive_coverage.members, null, 2)}</pre></details>
          {report.archive_coverage.gaps.length > 0 && <details open><summary>内部覆盖缺口</summary><pre>{JSON.stringify(report.archive_coverage.gaps, null, 2)}</pre></details>}</>}
        </section>}
        {report.file_analysis && <section className="card">
          <div className="card-head"><div><h2>文件内容特征</h2><p className="card-sub">格式识别及有界静态观察，独立于引擎裁决</p></div><Chip tone={report.review_required ? 'review' : 'info'}>{report.review_required ? '特征待复核' : '无组合提示'}</Chip></div>
          <dl className="meta"><div><dt>内容类型</dt><dd>{report.file_analysis.file_type}</dd></div><div><dt>识别依据</dt><dd>{report.file_analysis.recognition}</dd></div><div><dt>观察范围</dt><dd>{report.file_analysis.scope}</dd></div><div><dt>特征版本</dt><dd>{report.file_analysis.version}</dd></div></dl>
          {report.file_analysis.review_signals.length > 0 && <p className="notice">{report.file_analysis.review_signals.join('、')}</p>}
          {report.file_analysis.observations.length > 0 && <pre>{JSON.stringify(report.file_analysis.observations, null, 2)}</pre>}
          {report.file_analysis.limitations.length > 0 && <p className="notice">局限：{report.file_analysis.limitations.join('、')}</p>}
        </section>}
      </div>

      <div className="span-7 stack">
        <section className="card">
          <div className="card-head"><div><h2>检测来源图</h2><p className="card-sub">{sources.length ? `${sources.length} 条具体证据来自 ${new Set(sources.map(s => s.engine)).size} 个引擎` : '没有引擎给出风险证据'}</p></div></div>
          <SourceMap nodes={nodes} sources={sources} coreValue={statusText[report.verdict] ?? report.verdict} coreLabel="本文件" coreTone={verdictTone}/>
        </section>
        {script && <section className="card">
          <div className="card-head"><h2>脚本静态分析</h2></div>
          <p className="card-sub">{script.method === 'python_ast' ? 'Python 语法树' : '文本特征匹配'} · {script.encoding.toUpperCase()} · {script.truncated ? '仅检查开头 ' : '已检查 '}{bytesText(script.bytes_inspected)} · {script.lines_inspected} 行</p>
          {script.method === 'python_ast' && <p>导入 {script.imports} 处 · 函数 {script.functions} 个 · 调用 {script.calls} 处</p>}
          <ul>{script.features.map(item => <li key={item.line + '-' + item.category}>第 {item.line} 行 · {featureNames[item.category] ?? item.category}</li>)}</ul>
          <p className="notice">{script.features.length ? '最多展示 16 处代码线索，文本匹配可能包含字符串或注释。' : '检查范围内没有识别到已知特征。'}这些线索不代表操作实际发生，不参与恶意判定。</p>
        </section>}
        <section className="card">
          <div className="card-head"><div><h2>五引擎证据</h2><p className="card-sub">命中、未命中、超时、错误、不可用与不适用都单独保留</p></div></div>
          <div className="engine-list">{engines.map(engine => {
            const result = report.engines[engine.id];
            return <details key={engine.id} className="engine-row" data-hit={Boolean(result?.risk_signal)} open={Boolean(result?.risk_signal)}>
              <summary><span className="engine-badge">{engine.short}</span><div><strong>{engine.name}</strong><small>{engine.kind}</small></div><Chip tone={result?.informational_only ? 'info' : tone(result?.status)}>{result?.informational_only ? '仅提示' : result ? statusText[result.status] ?? result.status : '未返回（弃权）'}</Chip><span className="ms">{msText(result?.elapsed_ms)}</span><ChevronRight className="chev" aria-hidden="true"/></summary>
              <div className="engine-body"><dl className="meta"><div><dt>引擎版本</dt><dd className="mono">{result?.engine_version ?? '未返回'}</dd></div><div><dt>资产版本</dt><dd className="mono">{result?.artifact_version ?? '未配置'}</dd></div></dl>
                {result?.evidence.length ? <Evidence items={result.evidence} name={engine.name}/> : <p className="card-sub">无返回证据；请结合状态阅读，不能据此认定安全。</p>}</div>
            </details>;
          })}</div>
          <p className="notice">各引擎并行执行，耗时不能相加为总时延。</p>
        </section>

      </div>
    </div>
  </Shell>;
}

/** Evidence as readable fields first; the untouched JSON stays one click away. */
function Evidence({ items, name }: { items: unknown[]; name: string }) {
  const shown = items.slice(0, 12);
  return <><ul className="evidence">{shown.map((item, index) => {
    const fields = item && typeof item === 'object' && !Array.isArray(item) ? Object.entries(item).filter(([, value]) => value != null && typeof value !== 'object') : [['', String(item)]];
    return <li key={index}><dl>{fields.map(([key, value]) => <div key={key}>{key && <dt>{key}</dt>}<dd>{String(value)}</dd></div>)}</dl></li>;
  })}</ul>
  <details className="raw"><summary>原始 JSON{items.length > shown.length ? `（共 ${items.length} 条，上方显示前 ${shown.length} 条）` : ''}</summary><pre tabIndex={0} aria-label={`${name} 原始证据`}>{JSON.stringify(items, null, 2)}</pre></details></>;
}
