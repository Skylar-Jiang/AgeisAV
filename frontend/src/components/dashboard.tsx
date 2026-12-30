'use client';
import { useState } from 'react';
import { ArrowUpRight, Cpu, FileWarning, ShieldAlert, Zap } from 'lucide-react';
import { bytesText, durationParts, engines, evidenceSources, Inventory, msText, reportHref, RuntimeStatistics, ScanReport, statusText, TaskList, timeText, tone } from '@/lib/api';
import { useApi, useTaskDetails } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';
import { DotNumber } from './dot-number';
import { EngineLamps, PostureMesh, Ticks } from './charts';
import { MapEngine, MapSource, SourceMap } from './source-map';

type Row = { task: string; index: number; name: string; size: number; created: string; status: string; verdict: string | null; report: ScanReport | null };
const FLAGGED = new Set(['malicious', 'suspicious']);

export function Dashboard() {
  const list = useApi<TaskList>('/v1/tasks?limit=20', 3000);
  const inventory = useApi<Inventory>('/v1/engines');
  const stats = useApi<RuntimeStatistics>('/v1/statistics', 10000);
  const details = useTaskDetails(list.data?.tasks ?? []);
  const [filter, setFilter] = useState<'all' | 'flagged' | 'abstain'>('all');
  const reload = () => { list.reload(); inventory.reload(); stats.reload(); };

  const rows: Row[] = (list.data?.tasks ?? []).flatMap(task => task.files.map((file, index) => {
    const report = details[task.id]?.files[index]?.report ?? null;
    return { task: task.id, index, name: file.name, size: file.size_bytes, created: task.created_at, status: file.status, verdict: file.verdict ?? report?.verdict ?? null, report };
  }));
  const recent = rows.slice(0, 40);
  const reports = recent.filter(row => row.report).map(row => row as Row & { report: ScanReport });
  const flagged = recent.filter(row => FLAGGED.has(row.verdict ?? ''));
  const malicious = recent.filter(row => row.verdict === 'malicious').length;
  const failedRows = recent.filter(row => !row.verdict && row.status !== 'queued' && row.status !== 'running');
  const ready = inventory.data?.engines.filter(engine => engine.status === 'ready').length ?? 0;
  const unavailable = inventory.data?.engines.filter(engine => engine.status !== 'ready').map(engine => engines.find(e => e.id === engine.id)?.name ?? engine.id) ?? [];
  const abstentions = Object.values(stats.data?.recent.engines ?? {}).reduce((sum, engine) => sum + engine.abstentions, 0);

  // Source map aggregated over the full reports we have loaded.
  const nodes: MapEngine[] = engines.map(engine => {
    const results = reports.map(row => row.report.engines[engine.id]).filter(Boolean);
    const hits = results.filter(result => result.risk_signal).length;
    const negatives = results.filter(result => result.status === 'no_match').length;
    const inapplicable = results.length > 0 && results.every(result => result.status === 'not_applicable');
    return { id: engine.id, state: hits ? 'hit' : negatives ? 'clear' : 'abstain', caption: hits ? `${hits} 份命中` : negatives ? '未命中' : inapplicable ? '不适用' : results.length ? '弃权' : '无报告' };
  });
  const sourceCounts = new Map<string, MapSource>();
  for (const row of reports) for (const source of evidenceSources(row.report)) {
    const key = source.engine + '|' + source.label;
    const current = sourceCounts.get(key);
    sourceCounts.set(key, { ...source, count: (current?.count ?? 0) + 1 });
  }
  const filteredFeed = recent.filter(row => filter === 'all' || (filter === 'flagged' ? FLAGGED.has(row.verdict ?? '') : !row.verdict)).slice(0, 7);

  const riskReports = reports.filter(row => FLAGGED.has(row.report.verdict));
  const insights = [
    ...[...riskReports].sort((a, b) => Number(b.report.verdict === 'malicious') - Number(a.report.verdict === 'malicious')).slice(0, 3).map(row => ({
      key: row.task + row.index, href: reportHref(row.task, row.index), title: row.name, tone: tone(row.report.verdict), chip: statusText[row.report.verdict],
      text: evidenceSources(row.report).map(source => `${engines.find(e => e.id === source.engine)?.name}：${source.label}`).slice(0, 3).join('；') || '有引擎产生风险信号',
    })),
    ...(inventory.data?.engines ?? []).filter(engine => engine.status !== 'ready').map(engine => ({
      key: engine.id, href: '/assets/', title: `${engines.find(e => e.id === engine.id)?.name} 当前不可用`, tone: 'abstain' as const, chip: '配置',
      text: engine.id === 'clamav' ? '启动本机 127.0.0.1:3310 的 ClamAV sidecar 后恢复特征库检测；在此之前该引擎弃权，不计为阴性。' : engine.id === 'lightgbm' ? '缺少独立 ML 环境或模型资产校验失败；模型判断弃权。' : '该引擎弃权，报告中单独标记。',
    })),
  ].slice(0, 4);

  const p50 = durationParts(stats.data?.recent.file_wall.p50_ms), p95 = durationParts(stats.data?.recent.file_wall.p95_ms);
  const actions = <div className="top-actions"><a className="btn btn-primary" href="/"><Zap/>快速扫描</a><a className="btn" href="/tasks/">全部任务</a></div>;
  if (list.status === 'unauthorized') return <Shell view="dashboard" title="态势总览"><AccessGate onConnected={reload}/></Shell>;

  return <Shell view="dashboard" title="态势总览" subtitle="本机五引擎静态检测的最近证据。数据全部来自本地服务。" actions={actions}>
    {list.status === 'error' && <ErrorBar message={list.error} onRetry={reload} label="重新连接"/>}
    <div className="grid">
      <section className="card span-4 posture" data-tint="violet">
        <div className="card-head"><div><h2>检测态势</h2><p className="card-sub">最近 {recent.length} 个文件的证据分布</p></div>{malicious ? <Chip tone="critical">恶意参考命中</Chip> : flagged.length ? <Chip tone="review">有待复核</Chip> : <Chip tone="info">暂无风险信号</Chip>}</div>
        <div className="posture-score"><DotNumber value={`${flagged.length}/${recent.length}`} size={44} label={`${recent.length} 个文件中 ${flagged.length} 个产生风险信号`}/><small>产生风险信号 / 最近文件</small></div>
        <PostureMesh peaks={[...recent].reverse().map(row => ({ name: row.name, tone: row.verdict === 'malicious' ? 'critical' : row.verdict === 'suspicious' ? 'review' : row.verdict ? 'quiet' : 'none' }))}/>
        {recent.length ? <dl className="figures posture-figures"><div><dt>单文件 P50</dt><dd>{p50[0]}<small>{p50[1]}</small></dd></div><div><dt>单文件 P95</dt><dd>{p95[0]}<small>{p95[1]}</small></dd></div><div><dt>没有结论</dt><dd>{failedRows.length}<small>个</small></dd></div></dl> : <p className="posture-text">还没有扫描记录。点击「快速扫描」提交第一个文件。</p>}
      </section>

      <div className="span-3 stack stack-fill">
        <a className="card kpi" data-tint="amber" href="/tasks/"><div className="kpi-top"><ShieldAlert aria-hidden="true"/><ArrowUpRight aria-hidden="true"/></div>
          <div className="kpi-bottom"><div><DotNumber value={flagged.length} size={42}/><div className="kpi-label">需复核文件</div></div><div className="kpi-break">恶意 {malicious}<br/>可疑 {flagged.length - malicious}<br/>未定 {recent.filter(row => row.verdict === 'undetermined').length}</div></div></a>
        <a className="card kpi" data-tint="violet" href="/statistics/"><div className="kpi-top"><FileWarning aria-hidden="true"/><ArrowUpRight aria-hidden="true"/></div>
          <div className="kpi-bottom"><div><DotNumber value={abstentions} size={42}/><div className="kpi-label">引擎弃权次数</div></div><div className="kpi-break">最近 {stats.data?.recent.reports ?? 0} 份报告<br/>不计为阴性</div></div></a>
        <a className="card kpi" data-tint="teal" href="/assets/"><div className="kpi-top"><Cpu aria-hidden="true"/><ArrowUpRight aria-hidden="true"/></div>
          <div className="kpi-bottom"><div><DotNumber value={inventory.data ? `${ready}/5` : '-'} size={42}/><div className="kpi-label">引擎就绪</div></div><div className="kpi-break">{!inventory.data ? (inventory.status === 'error' ? '资产读取失败' : '正在核验') : unavailable.length ? unavailable.join('、') + ' 不可用' : ready === 5 ? '全部就绪' : '状态不完整'}<br/>{inventory.data?.rules.count ?? '—'} 条 YARA 规则</div></div></a>
      </div>

      <section className="card span-5">
        <div className="card-head"><h2>实时扫描流 <span className="live-tag">实时</span></h2>
          <select className="select" value={filter} aria-label="筛选扫描流" onChange={event => setFilter(event.target.value as typeof filter)}><option value="all">全部文件</option><option value="flagged">需复核</option><option value="abstain">无结论</option></select></div>
        {list.status === 'loading' ? <div className="skeleton" style={{ height: 280 }}/> : filteredFeed.length ? <div className="feed">{filteredFeed.map(row => {
          const score = row.report?.engines.lightgbm?.score;
          return <a key={row.task + row.index} className="feed-row" href={reportHref(row.task, row.index)} data-highlight={FLAGGED.has(row.verdict ?? '')} aria-label={`查看 ${row.name} 检测详情`}>
            <div style={{ minWidth: 0 }}><div className="feed-title">{row.name}</div><div className="feed-meta">{timeText(row.created).slice(-8, -3)} · {bytesText(row.size)}{score != null && <> · 模型分 {score.toFixed(2)}</>}</div></div>
            <EngineLamps report={row.report}/>
            <span className="chip" data-tone={tone(row.verdict ?? row.status)}>{statusText[row.verdict ?? row.status] ?? row.status}</span>
            <span className="feed-open"><ArrowUpRight aria-hidden="true"/></span>
          </a>;
        })}</div> : <div className="empty"><h3>{filter === 'all' ? '还没有扫描记录' : '没有符合筛选的文件'}</h3><p>不会自动填充演示结果。</p></div>}
      </section>

      <section className="card span-7">
        <div className="card-head"><div><h2>检测来源图</h2><p className="card-sub">哪些引擎、凭哪条证据发出提示 · 基于最近 {reports.length} 份完整报告</p></div></div>
        <SourceMap nodes={nodes} sources={[...sourceCounts.values()].sort((a, b) => (b.count ?? 0) - (a.count ?? 0))} coreValue={String(riskReports.length)} coreTone={riskReports.some(row => row.report.verdict === 'malicious') ? 'critical' : riskReports.length ? 'review' : 'info'} coreLabel="风险报告"/>
      </section>

      <section className="card span-5">
        <div className="card-head"><h2>证据洞察与建议</h2></div>
        {insights.length ? insights.map(item => <a key={item.key} className="insight" href={item.href}><strong>{item.title}</strong><Chip tone={item.tone}>{item.chip}</Chip><p>{item.text}</p></a>)
          : !inventory.data || list.status === 'loading' || reports.length < recent.filter(row => row.status === 'completed').length
            ? <div className="empty"><h3>证据正在核验</h3><p>资产或完整报告尚未返回，暂不判断引擎是否全部就绪、是否存在风险信号。</p></div>
            : <div className="empty"><h3>暂无需要处理的事项</h3><p>{ready === 5 ? '五个引擎均就绪。' : '引擎状态尚未完整就绪。'}{reports.length ? '已读取的最近报告没有风险信号。' : '尚无完整扫描报告。'}未命中仍不代表安全。</p></div>}
      </section>

      <section className="card span-12">
        <div className="card-head"><div><h2>引擎状态</h2><p className="card-sub">柱条为最近报告：绿色 = 正常返回，金色 = 产生风险信号，暗色 = 弃权或无报告</p></div><a className="btn btn-ghost" href="/statistics/">运行统计<ArrowUpRight/></a></div>
        <div className="engine-health">{engines.map(engine => {
          const state = inventory.data?.engines.find(item => item.id === engine.id)?.status;
          const cost = stats.data?.recent.engines[engine.id]?.cost;
          const ticks = [...reports].reverse().map(row => { const result = row.report.engines[engine.id]; return !result ? 'off' as const : result.risk_signal ? 'hit' as const : ['matched', 'no_match'].includes(result.status) ? 'on' as const : 'off' as const; });
          return <div key={engine.id} className="engine-tile"><header><strong>{engine.name}</strong><Chip tone={tone(state)}>{state ? statusText[state] ?? state : '待核验'}</Chip></header><small>{engine.kind}</small><Ticks values={ticks}/><footer><span>P50 {msText(cost?.p50_ms)}</span><span>P95 {msText(cost?.p95_ms)}</span></footer></div>;
        })}</div>
      </section>
    </div>
  </Shell>;
}
