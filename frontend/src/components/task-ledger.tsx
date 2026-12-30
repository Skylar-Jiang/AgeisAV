'use client';
import { useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { ArrowUpRight, ChevronRight, RefreshCw } from 'lucide-react';
import { api, bytesText, reportHref, statusText, TaskList, terminal, timeText, tone } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';

const TABS = [['all', '全部任务'], ['active', '处理中'], ['terminal', '已结束']] as const;

export function TaskLedger() {
  const parameters = useSearchParams();
  const rawOffset = Number(parameters.get('offset') ?? 0);
  const offset = Number.isInteger(rawOffset) ? Math.max(0, Math.min(1000000, rawOffset)) : 0;
  const state = TABS.some(([id]) => id === parameters.get('state')) ? parameters.get('state')! : 'all';
  const resource = useApi<TaskList>(`/v1/tasks?limit=21&offset=${offset}&state=${state}`, 3000);
  const [notice, setNotice] = useState('');
  const page = (next: number) => `/tasks/?state=${state}&offset=${next}`;
  async function cancel(id: string) {
    try { await api(`/v1/tasks/${id}/cancel`, { method: 'POST' }); resource.reload(); setNotice('取消请求已记录，已完成报告保留。'); }
    catch (error) { setNotice(error instanceof Error ? error.message : '取消请求失败'); }
  }
  if (resource.status === 'unauthorized') return <Shell view="tasks" title="任务与历史"><AccessGate onConnected={resource.reload}/></Shell>;
  const jobs = resource.data?.tasks.slice(0, 20) ?? [];
  return <Shell view="tasks" title="任务与历史" subtitle="每个方块是一个文件：红 = 恶意，金 = 需复核，绿 = 良性参考，灰 = 未定。完成、错误、中断与取消都完整保留。"
    actions={<div className="top-actions"><nav className="tabs" aria-label="任务状态筛选">{TABS.map(([id, label]) => <a key={id} href={`/tasks/?state=${id}`} aria-current={state === id ? 'page' : undefined}>{label}</a>)}</nav><button className="btn" onClick={resource.reload}><RefreshCw/>刷新</button></div>}>
    {resource.status === 'error' && <ErrorBar message={resource.error} onRetry={resource.reload}/>}
    {notice && <p className="notice" role="status">{notice}</p>}
    <section className="card">
      {resource.status === 'loading' ? <div className="skeleton" style={{ height: 240 }}/> : jobs.length ? jobs.map(job => <details key={job.id} className="task" open={!terminal(job.status)}>
        <summary><div><strong>{job.files.map(file => file.name).slice(0, 3).join('、')}{job.files.length > 3 ? ` 等 ${job.total} 个` : ''}</strong><small>{timeText(job.created_at)} · 任务 <span className="mono">{job.id.slice(0, 12)}</span></small></div><span className="pips" role="img" aria-label={`${job.total} 个文件：${job.files.map(file => statusText[file.verdict ?? file.status] ?? file.status).join('、')}`}>{job.files.map((file, index) => <i key={index} data-tone={tone(file.verdict ?? file.status)} title={`${file.name} · ${statusText[file.verdict ?? file.status] ?? file.status}`}/>)}</span><span className="count">{job.finished}<small> / {job.total}</small></span><Chip tone={tone(job.status)}>{statusText[job.status] ?? job.status}</Chip><ChevronRight aria-hidden="true" style={{ width: 16, color: 'var(--faint)' }}/></summary>
        <div className="task-body">
          <progress aria-label={`任务 ${job.id} 文件进度`} max={job.total} value={job.finished}/>
          {job.status === 'interrupted' && <p className="notice">服务重启后上传字节已丢失，已完成报告保留。请重新提交未完成文件。</p>}
          {job.status === 'timed_out' && <p className="notice">任务超过截止时间；未完成项没有检测结论。</p>}
          <div className="task-files">{job.files.map((file, index) => <a key={index} href={reportHref(job.id, index)}><span>{file.name}</span><span>{bytesText(file.size_bytes)}</span><Chip tone={tone(file.verdict ?? file.status)}>{statusText[file.verdict ?? file.status] ?? file.status}</Chip><ArrowUpRight aria-hidden="true" style={{ width: 15, color: 'var(--faint)' }}/></a>)}</div>
          {!terminal(job.status) && <div><button className="btn" onClick={() => cancel(job.id)} disabled={job.status === 'cancelling'}>{job.status === 'cancelling' ? '正在取消…' : '取消未完成扫描'}</button></div>}
        </div>
      </details>) : <div className="empty"><h3>{state === 'active' ? '当前没有处理中任务' : '还没有任务'}</h3><p>从扫描工作台提交文件。</p></div>}
      <nav className="pager" aria-label="任务分页">{offset > 0 ? <a href={page(Math.max(0, offset - 20))}>← 上一页</a> : <span>已到最新记录</span>}<span>每页 20 个任务 · {resource.data?.persistent ? '已持久化' : '仅内存'}</span>{(resource.data?.tasks.length ?? 0) > 20 ? <a href={page(offset + 20)}>下一页 →</a> : <span/>}</nav>
    </section>
  </Shell>;
}
