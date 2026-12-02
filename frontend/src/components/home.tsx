'use client';
import { ArrowUpRight, File as FileIcon } from 'lucide-react';
import { bytesText, engines, Inventory, reportHref, statusText, TaskList, timeText, tone } from '@/lib/api';
import { useApi, useTaskDetails } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';
import { DotNumber } from './dot-number';
import { ScanComposer } from './scan-composer';

export function Home() {
  const list = useApi<TaskList>('/v1/tasks?limit=12', 3000);
  const inventory = useApi<Inventory>('/v1/engines');
  const details = useTaskDetails(list.data?.tasks.slice(0, 4) ?? []);
  const reload = () => { list.reload(); inventory.reload(); };
  if (list.status === 'unauthorized') return <Shell view="home" title="扫描工作台"><AccessGate onConnected={reload}/></Shell>;

  const rows = (list.data?.tasks ?? []).flatMap(task => task.files.map((file, index) => ({ task, file, index, report: details[task.id]?.files[index]?.report ?? null }))).slice(0, 12);
  const ready = inventory.data?.engines.filter(engine => engine.status === 'ready').length ?? 0;

  return <Shell view="home" title="扫描工作台" subtitle="从一个文件，看清每一条证据。五个引擎各自判断，结论、分歧和未完成的检测一起保留。"
    actions={<a className="btn" href="/dashboard/">查看态势总览<ArrowUpRight/></a>}>
    {list.status === 'error' && <ErrorBar message={list.error} onRetry={reload} label="重新连接"/>}
    <div className="grid">
      <ScanComposer className="span-8 composer-hero" title="开始分析" limits={inventory.data?.task_limits} cancellation={inventory.data?.task_limits.cancellation} onSubmitted={list.reload}/>

      <section className="card span-4" data-tint="violet">
        <div className="card-head"><div><h2>引擎就绪</h2><p className="card-sub">以服务实际返回为准</p></div><DotNumber value={inventory.data ? `${ready}/5` : '-'} size={26}/></div>
        {engines.map(engine => {
          const state = inventory.data?.engines.find(item => item.id === engine.id)?.status;
          return <div key={engine.id} className="insight"><strong>{engine.name}</strong><Chip tone={tone(state)}>{state ? statusText[state] ?? state : '待核验'}</Chip><p>{engine.kind}</p></div>;
        })}
      </section>

      <section className="card span-12">
        <div className="card-head"><div><h2>最近的分析</h2><p className="card-sub">来自本机服务的真实任务 · 最近 {rows.length} 个文件</p></div><a className="btn btn-ghost" href="/tasks/">全部任务<ArrowUpRight/></a></div>
        {list.status === 'loading' ? <div className="skeleton" style={{ height: 200 }}/> : rows.length ? <div className="feed">{rows.map(({ task, file, index, report }) => {
          const verdict = file.verdict ?? report?.verdict;
          const positives = report?.fusion?.positive_engines ?? [];
          return <a key={task.id + index} className="feed-row" href={reportHref(task.id, index)} data-highlight={verdict === 'suspicious' || verdict === 'malicious'} aria-label={`查看 ${file.name} 检测详情`}>
            <div style={{ minWidth: 0, display: 'flex', gap: 12, alignItems: 'center' }}><FileIcon aria-hidden="true" style={{ width: 18, height: 18, color: 'var(--faint)', flex: 'none' }}/><div style={{ minWidth: 0 }}><div className="feed-title">{file.name}</div><div className="feed-meta">{bytesText(file.size_bytes)} · {timeText(task.created_at)}{positives.length ? ' · ' + positives.map(id => engines.find(e => e.id === id)?.name).join(' · ') : ''}</div></div></div>
            <span className="feed-score">{file.elapsed_ms != null ? `${(file.elapsed_ms / 1000).toFixed(2)} s` : ''}</span>
            <span className="chip" data-tone={tone(verdict ?? file.status)}>{statusText[verdict ?? file.status] ?? file.status}</span>
            <span className="feed-open"><ArrowUpRight aria-hidden="true"/></span>
          </a>;
        })}</div> : <div className="empty"><h3>还没有扫描记录</h3><p>选择良性 PE 开始扫描。这里不会自动填充演示结果。</p></div>}
        <p className="notice">{list.data?.persistent ? '任务报告已持久化到本机 SQLite。' : '当前任务仅保存在服务内存中，重启后无法恢复。'}</p>
      </section>
    </div>
  </Shell>;
}
