'use client';
import { useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { RefreshCw } from 'lucide-react';
import { bytesText, engines, Inventory, statusText, tone } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { AccessGate, Chip, ErrorBar, Shell } from './shell';
import { DotNumber } from './dot-number';

export function AssetStatus() {
  const parameters = useSearchParams();
  const rawOffset = Number(parameters.get('rules') ?? 0);
  const offset = Number.isInteger(rawOffset) ? Math.max(0, Math.min(1000000, rawOffset)) : 0;
  const [origin, setOrigin] = useState('all');
  const coverage = useApi<{course_scope_complete:boolean; samples:{sample_id:string; real_validation:string; static_rules:{id:string; loaded:boolean}[]; behavior_rules:{id:string}[]; gaps:string[]}[]; virusshare:{unique_scanned:number;target:number};benign:{unique_scanned:number;target:number}}>('/v1/course-coverage');
  const admission = useApi<{enabled:boolean;counts:Record<string,number>;stages:Record<string,number>}>('/v1/rule-admission');
  const resource = useApi<Inventory>('/v1/engines');
  if (resource.status === 'unauthorized') return <Shell view="assets" title="规则与模型"><AccessGate onConnected={() => { resource.reload(); coverage.reload(); admission.reload(); }}/></Shell>;
  const data = resource.data;
  const filtered = (data?.rules.entries ?? []).filter(r => origin === 'all' || (r.rule_origin ?? 'public') === origin);
  const pageOffset = origin === 'all' ? offset : 0;
  const sources = new Map<string, number>();
  for (const rule of data?.rules.entries ?? []) { const host = (() => { try { return new URL(rule.source).host; } catch { return rule.source; } })(); sources.set(host, (sources.get(host) ?? 0) + 1); }
  const topSources = [...sources.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  return <Shell view="assets" title="规则与模型" subtitle="本机服务加载的检测资产与版本，只读展示，不修改冻结阈值。" actions={<button className="btn" onClick={resource.reload}><RefreshCw/>重新核验</button>}>
    {resource.status === 'error' && <ErrorBar message={resource.error} onRetry={resource.reload}/>}
    {!data ? <div className="skeleton" style={{ height: 300 }}/> : <div className="grid">
      <section className="card span-4 kpi" data-tint="violet"><div className="kpi-top">YARA-X 规则</div><div className="kpi-bottom"><DotNumber value={data.rules.count} size={36}/><div className="kpi-break">带来源与版本<br/>编译后加载</div></div></section>
      <section className="card span-4 kpi" data-tint="teal"><div className="kpi-top">参考哈希记录</div><div className="kpi-bottom"><DotNumber value={data.hash_reference_count} size={36}/><div className="kpi-break">SHA-256 精确匹配<br/>TLSH / SSDeep 相似度</div></div></section>
      <section className="card span-4 kpi" data-tint="amber"><div className="kpi-top">融合策略</div><div className="kpi-bottom"><strong style={{ fontSize: 22, fontWeight: 500 }} className="mono">{data.fusion_policy}</strong><div className="kpi-break">服务版本<br/><span className="mono">{data.service_release ?? '源码运行'}</span></div></div></section>

      <section className="card span-7"><div className="card-head"><h2>五引擎资产</h2></div>
        <div className="table-wrap"><table><thead><tr><th>引擎</th><th>状态</th><th>引擎版本</th><th>资产版本</th></tr></thead><tbody>{engines.map(engine => { const item = data.engines.find(row => row.id === engine.id); return <tr key={engine.id}><td>{engine.name}<div className="card-sub">{engine.kind}</div></td><td><Chip tone={tone(item?.status)}>{item ? statusText[item.status] ?? item.status : '未返回'}</Chip>{item?.reason && <div className="card-sub">{item.reason}</div>}</td><td className="mono">{item?.engine_version ?? '—'}</td><td className="mono" style={{ overflowWrap: 'anywhere' }}>{item?.artifact_version ?? '未配置'}</td></tr>; })}</tbody></table></div>
      </section>

      <section className="card span-5"><div className="card-head"><h2>规则来源分布</h2></div>
        <div className="bars">{topSources.map(([host, count]) => <div className="bar" key={host}><span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }} title={host}>{host}</span><div className="bar-track"><div className="bar-fill" style={{ width: `${count / (topSources[0]?.[1] ?? 1) * 100}%` }}/></div><strong>{count}</strong></div>)}</div>
        <p className="notice">规则数量不代表检测质量。</p>
      </section>

      <section className="card span-6"><div className="card-head"><h2>冻结模型配置</h2><Chip tone={data.ml?.assets_valid ? 'ok' : 'abstain'}>{data.ml?.assets_valid ? '校验通过' : '不可用'}</Chip></div>
        {data.ml ? <><dl className="meta"><div><dt>配置</dt><dd>{data.ml.profile}</dd></div><div><dt>特征维数</dt><dd>{data.ml.feature_dim ?? '—'}</dd></div><div><dt>特征实现</dt><dd className="mono">{data.ml.feature_implementation ?? '—'}</dd></div><div><dt>路由</dt><dd>Win32/.NET → {data.ml.routing.win32} · Win64 → {data.ml.routing.win64}</dd></div></dl>
          <div className="table-wrap" style={{ marginTop: 12 }}><table><thead><tr><th>模型</th><th>版本</th><th>范围</th><th className="num">阈值</th></tr></thead><tbody>{Object.entries(data.ml.models).map(([id, model]) => <tr key={id}><td>{id}</td><td className="mono">{model.version}</td><td>{model.scope.join(' / ')}</td><td className="num">{model.threshold}</td></tr>)}</tbody></table></div></>
          : <p className="card-sub">未配置 ML 资产，模型判断弃权。</p>}
        <p className="notice">分数不是恶意概率；冻结阈值不代表本机部署已达到低误报目标。</p>
      </section>

      <section className="card span-6"><div className="card-head"><h2>服务与资源策略</h2></div>
        <dl className="meta"><div><dt>报告存储</dt><dd>{data.task_limits.persistent ? 'SQLite 持久化' : '仅内存'}</dd></div><div><dt>文件 / 任务截止</dt><dd>{data.task_limits.file_timeout_seconds ?? '—'} / {data.task_limits.task_deadline_seconds ?? '—'} 秒</dd></div><div><dt>扫描内存额度</dt><dd>{data.task_limits.memory_bytes ? bytesText(data.task_limits.memory_bytes) : '—'}</dd></div><div><dt>取消机制</dt><dd>{data.task_limits.cancellation === 'process_tree' ? '独立进程树终止' : '协作取消'}</dd></div><div><dt>单文件 / 单任务上限</dt><dd>{bytesText(data.task_limits.max_file_bytes)} / {bytesText(data.task_limits.max_task_bytes)}</dd></div><div><dt>每任务文件数</dt><dd>{data.task_limits.max_files}</dd></div></dl>
      </section>

      <section className="card span-12"><div className="card-head"><h2>公开规则候选准入</h2><Chip tone="review">隔离候选 · 未默认启用</Chip></div>{admission.data ? <><p>已固定来源的候选：YARA {admission.data.counts.yara}，Sigma {admission.data.counts.sigma}。</p><p className="card-sub">{Object.entries(admission.data.stages).map(([key,n])=>`${key}: ${n}`).join('；')}</p></> : <p className="card-sub">{admission.status === 'error' ? '候选清单不可用或校验失败，未计入稳定规则数量。' : '正在核验候选清单…'}</p>}<p className="notice">编译与选择器兼容不等于真实检出率。候选与当前已加载的稳定规则分开，正反例、误报、性能和许可准入记录单独保留。</p></section>
      <section className="card span-12"><div className="card-head"><h2>课程检测覆盖</h2><Chip tone="review">{coverage.data?.course_scope_complete ? '范围已核实' : '范围待核实'}</Chip></div>
        {coverage.status === 'error' ? <ErrorBar message={coverage.error} onRetry={coverage.reload} label="重试"/> : !coverage.data ? <p>正在读取课程覆盖…</p> : <><p className="notice">历史材料与候选规则库存，非本轮真实检出率。VirusShare {coverage.data.virusshare.unique_scanned}/{coverage.data.virusshare.target}，良性 {coverage.data.benign.unique_scanned}/{coverage.data.benign.target}。</p><div className="table-wrap"><table><thead><tr><th>课程文件</th><th>静态库存 / 已加载</th><th>行为库存</th><th>验证缺口</th></tr></thead><tbody>{coverage.data.samples.map(r => <tr key={r.sample_id}><td>{r.sample_id}</td><td>{r.static_rules.length} / {r.static_rules.filter(x => x.loaded).length}</td><td>{r.behavior_rules.length}</td><td>{r.gaps.join('；')}</td></tr>)}</tbody></table></div></>}
      </section>
      <section className="card span-12"><div className="card-head"><h2>已加载 YARA 规则</h2><select aria-label="规则来源筛选" value={origin} onChange={event=>setOrigin(event.target.value)}><option value="all">全部来源</option><option value="public">公开</option><option value="course">课程</option><option value="report_candidate">报告候选</option></select><span className="card-sub">{filtered.length ? Math.min(pageOffset + 1, filtered.length) : 0}–{Math.min(pageOffset + 20, filtered.length)} / {filtered.length}</span></div>
        {filtered.slice(pageOffset, origin === 'all' ? pageOffset + 20 : undefined).map(rule => <details key={rule.rule_id} className="rule-row"><summary><code>{rule.rule_id}</code><span className="card-sub">{rule.version}</span></summary><dl className="meta"><div><dt>来源</dt><dd className="mono">{rule.source} · {rule.rule_origin ?? 'public'} · {rule.rule_kind ?? 'upstream_feature'}</dd></div><div><dt>范围 / 置信标记</dt><dd>{String(rule.scope)} / {String(rule.confidence)}</dd></div></dl></details>)}
        {origin === 'all' && <nav className="pager" aria-label="规则分页">{offset > 0 ? <a href={`/assets/?rules=${Math.max(0, offset - 20)}`}>← 上一页</a> : <span/>}{offset + 20 < data.rules.count ? <a href={`/assets/?rules=${offset + 20}`}>下一页 →</a> : <span/>}</nav>}
      </section>
    </div>}
  </Shell>;
}
