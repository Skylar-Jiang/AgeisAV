'use client';
import { useRef, useState } from 'react';
import { ArrowRight, UploadCloud, X } from 'lucide-react';
import { api, bytesText, encodeFiles, Inventory, reportHref, ScanTask, statusText, terminal } from '@/lib/api';
import { useApi } from '@/lib/use-api';

export function ScanComposer({ limits, cancellation, onSubmitted, onClose, className = 'span-12', title = '新建扫描' }: { limits?: Inventory['task_limits']; cancellation?: string; onSubmitted: () => void; onClose?: () => void; className?: string; title?: string }) {
  const [selected, setSelected] = useState<File[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [failure, setFailure] = useState('');
  const picker = useRef<HTMLInputElement>(null);
  const submissionKey = useRef<string | null>(null);
  const active = useApi<ScanTask>(activeId ? `/v1/tasks/${activeId}` : null, 1000);
  const job = active.data;
  const working = Boolean(activeId && active.errorStatus !== 404 && (!job || !terminal(job.status)));
  const maxFiles = limits?.max_files ?? 20, maxFile = limits?.max_file_bytes ?? 16 * 1024 ** 2, maxTask = limits?.max_task_bytes ?? 32 * 1024 ** 2;

  function choose(files: File[]) {
    submissionKey.current = null;
    if (files.length > maxFiles || files.some(file => file.size > maxFile) || files.reduce((sum, file) => sum + file.size, 0) > maxTask) {
      setSelected([]); setFailure(`文件超出预算：最多 ${maxFiles} 个、单文件 ${bytesText(maxFile)}、总计 ${bytesText(maxTask)}。`);
    } else { setSelected(files); setFailure(''); }
    if (picker.current) picker.current.value = '';
  }
  async function submit() {
    setBusy(true); setFailure(''); setNotice('正在读取文件并提交到本机服务…');
    try {
      submissionKey.current ??= crypto.randomUUID();
      const single = selected.length === 1 ? selected[0] : undefined;
      const headers = new Headers({ 'Idempotency-Key': submissionKey.current });
      headers.set('Content-Type', single ? 'application/octet-stream' : 'application/json');
      if (single) headers.set('X-Aegis-Filename', encodeURIComponent(single.name));
      const created = await api<ScanTask>('/v1/tasks', {
        method: 'POST', headers, body: single ?? JSON.stringify(await encodeFiles(selected)),
      });
      setActiveId(created.id); setSelected([]); submissionKey.current = null;
      setNotice('任务已提交，进度以服务返回的文件状态为准。'); onSubmitted();
    } catch (error) { setFailure(error instanceof Error ? error.message : '提交失败'); setNotice(''); }
    finally { setBusy(false); }
  }
  async function cancel() {
    if (!activeId) return;
    try { await api(`/v1/tasks/${activeId}/cancel`, { method: 'POST' }); active.reload(); setNotice(cancellation === 'process_tree' ? '已请求取消：将终止当前扫描进程，已完成报告保留。' : '已请求取消：当前文件结束后停止。'); }
    catch (error) { setFailure(error instanceof Error ? error.message : '取消失败'); }
  }

  return <section className={`card ${className}`} data-tint="teal" aria-label="新建扫描">
    <div className="card-head"><div><h2>{title}</h2><p className="card-sub">{limits?.include_other ? 'PE / PDF / 脚本 / 网页 / 压缩包等' : 'EXE / DLL / SYS / PDF'} · 最多 {maxFiles} 个文件 · 仅静态扫描</p></div>{onClose && <button className="btn btn-ghost btn-icon" aria-label="收起" onClick={onClose}><X/></button>}</div>
    <div className="composer">
      <div className="dropzone" data-over={over} role="button" tabIndex={0} onClick={() => picker.current?.click()} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); picker.current?.click(); } }}
        onDragOver={event => { event.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={event => { event.preventDefault(); setOver(false); choose(Array.from(event.dataTransfer.files)); }}>
        <UploadCloud aria-hidden="true"/>
        <div><strong>{selected.length ? `${selected.length} 个文件已就绪` : '拖入文件，或点击选择'}</strong><span>{selected.length ? selected.map(file => file.name).join('、') : '本机开发只上传良性文件；真实恶意样本留在隔离 VM 内扫描。'}</span></div>
      </div>
      <input ref={picker} type="file" hidden multiple accept={limits?.include_other ? undefined : '.exe,.dll,.sys,.pdf'} aria-label="选择待扫描文件" onChange={event => choose(Array.from(event.target.files ?? []))}/>
      <div className="composer-actions">
        <button className="btn btn-primary" onClick={submit} disabled={!selected.length || busy || working}>{busy ? '正在提交…' : '开始扫描'}<ArrowRight/></button>
        {working && <button className="btn" onClick={cancel} disabled={job?.cancel_requested}>{job?.cancel_requested ? '正在取消…' : '取消任务'}</button>}
      </div>
    </div>
    {activeId && <div className="progress-box" aria-live="polite">
      <header><strong>{job ? statusText[job.status] ?? job.status : '正在读取任务…'}</strong><span className="mono">{job ? `${job.finished} / ${job.total}` : ''}</span></header>
      <progress aria-label="文件处理进度" max={job?.total ?? 1} value={job?.finished ?? 0}/>
      {job?.status === 'interrupted' && <p className="notice">服务已重启。已完成报告保留，上传文件未暂存，请重新提交未完成文件。</p>}
      {job?.status === 'timed_out' && <p className="notice">任务超过截止时间，未完成项没有检测结论。</p>}
      {active.status === 'error' && <p className="notice" role="alert">{active.errorStatus === 404 ? '任务已不存在，可能服务已重启。' : active.error}</p>}
      {job && <div className="progress-files">{job.files.map((file, index) => <a key={index} href={reportHref(job.id, index)}>{file.name} · {statusText[file.verdict ?? file.report?.verdict ?? file.status] ?? file.status}</a>)}</div>}
    </div>}
    {failure && <p className="alert" role="alert" style={{ marginTop: 12 }}>{failure}</p>}
    <p className="notice" role="status">{notice}</p>
  </section>;
}
