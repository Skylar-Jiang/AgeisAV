'use client';
import { RefreshCw } from 'lucide-react';
import { bytesText, engines, msText, RuntimeStatistics as Statistics, statusText, tone } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';
import { DotNumber } from './dot-number';
import { EvaluationPanel } from './evaluation-panel';
import { QualityBenchPanel } from './quality-bench-panel';

export function RuntimeStatistics() {
  const resource = useApi<Statistics>('/v1/statistics');
  if (resource.status === 'unauthorized') return <Shell view="statistics" title="运行统计"><AccessGate onConnected={resource.reload}/></Shell>;
  const data = resource.data;
  const maxP50 = Math.max(1, ...engines.map(engine => data?.recent.engines[engine.id]?.cost.p50_ms ?? 0));
  return <Shell view="statistics" title="运行统计" subtitle="任务状态、弃权与扫描成本。运行记录是诊断数据，不等于准确率实验。" actions={<button className="btn" onClick={resource.reload}><RefreshCw/>刷新</button>}>
    {resource.status === 'error' && <ErrorBar message={resource.error} onRetry={resource.reload}/>}
    {!data ? <div className="skeleton" style={{ height: 300 }}/> : <div className="grid">
      {[['累计任务', data.task_count, 'violet'], ['累计文件', data.file_count, 'teal'], ['处理中任务', data.pending, 'amber'], ['缓存复用报告', data.recent.cached_reports, 'violet']].map(([label, value, tint]) =>
        <section key={label as string} className="card span-3 kpi" data-tint={tint as string}><div className="kpi-top">{label}</div><DotNumber value={value as number} size={34}/></section>)}

      <section className="card span-5"><div className="card-head"><h2>文件墙钟</h2><span className="card-sub">最近 {data.recent.file_wall.n} 个文件</span></div>
        <dl className="gauge-side" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr' }}><div><dt>P50</dt><dd>{msText(data.recent.file_wall.p50_ms)}</dd></div><div><dt>P95</dt><dd>{msText(data.recent.file_wall.p95_ms)}</dd></div></dl>
        <p className="notice">包含独立扫描进程启动、规则加载与全部引擎；混合了不同文件大小和冷/热状态。已保留上传字节 {bytesText(data.reserved_bytes)}。</p>
      </section>

      <section className="card span-7"><div className="card-head"><h2>引擎耗时 P50</h2><span className="card-sub">引擎并行执行，不能相加</span></div>
        <div className="bars">{engines.map(engine => { const cost = data.recent.engines[engine.id]?.cost; return <div className="bar" key={engine.id}><span>{engine.name}</span><div className="bar-track"><div className="bar-fill" style={{ width: `${(cost?.p50_ms ?? 0) / maxP50 * 100}%` }}/></div><strong>{msText(cost?.p50_ms)}</strong></div>; })}</div>
      </section>

      <section className="card span-12"><div className="card-head"><h2>引擎返回状态</h2><span className="card-sub">最近 {data.recent.reports} 份报告 · {data.recent.distinct_report_sha256} 个不同 SHA-256</span></div>
        <div className="table-wrap"><table><thead><tr><th>引擎</th><th>返回状态</th><th className="num">弃权 / 报告</th><th className="num">P50</th><th className="num">P95</th></tr></thead>
          <tbody>{engines.map(engine => { const item = data.recent.engines[engine.id]; return <tr key={engine.id}><td>{engine.name}</td><td style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>{Object.entries(item?.statuses ?? {}).map(([status, count]) => <Chip key={status} tone={tone(status)}>{(statusText[status] ?? (status === 'missing' ? '缺失' : status))} {count}</Chip>)}{!Object.keys(item?.statuses ?? {}).length && <span className="card-sub">无记录</span>}</td><td className="num">{item?.abstentions ?? 0} / {data.recent.reports}</td><td className="num">{msText(item?.cost.p50_ms)}</td><td className="num">{msText(item?.cost.p95_ms)}</td></tr>; })}</tbody></table></div>
      </section>

      <section className="card span-6"><div className="card-head"><h2>任务状态</h2></div><dl className="meta">{Object.entries(data.task_statuses).map(([status, count]) => <div key={status}><dt>{statusText[status] ?? status}</dt><dd className="mono">{count}</dd></div>)}</dl>{!data.task_count && <p className="card-sub">尚无任务。</p>}</section>
      <section className="card span-6"><div className="card-head"><h2>文件状态</h2></div><dl className="meta">{Object.entries(data.file_statuses).map(([status, count]) => <div key={status}><dt>{statusText[status] ?? status}</dt><dd className="mono">{count}</dd></div>)}</dl><p className="notice">失败、中断、取消与超时单独保留，不算作阴性。</p></section>

      <EvaluationPanel/>
      <QualityBenchPanel/>
      <p className="notice span-12">统计生成于 {new Date(data.generated_at).toLocaleString('zh-CN')} · {data.persistent ? 'SQLite 正式任务记录' : '仅当前内存记录'}</p>
    </div>}
  </Shell>;
}
